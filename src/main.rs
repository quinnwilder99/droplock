#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use eframe::Renderer;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::PathBuf;

/// Erases all memory before it is given back. Passwords and file contents pass
/// through many buffers, some of them in libraries, and none should linger.
struct Wiping;

#[global_allocator]
static ALLOCATOR: Wiping = Wiping;

// SAFETY: allocation is left to the system allocator. Before memory is freed it
// is still valid for `layout.size()` bytes and no longer used by anyone.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            ptr.write_bytes(0, layout.size());
            // Keeps the compiler from dropping the write as useless.
            std::hint::black_box(ptr);
            System.dealloc(ptr, layout);
        }
    }
    // `realloc` keeps its default: allocate, copy, then `dealloc` above.
}

/// Where the program last ran into an internal error. The error's own text is
/// left out, because it might contain names of files.
static LAST_PANIC: parking_lot::Mutex<String> = parking_lot::Mutex::new(String::new());

pub fn internal_error() -> String {
    format!("Droplock ran into an internal error ({} in version {}).", LAST_PANIC.lock(), env!("CARGO_PKG_VERSION"))
}

fn tell(text: &str) {
    rfd::MessageDialog::new().set_title("Droplock").set_level(rfd::MessageLevel::Error).set_description(text).show();
}

fn main() {
    droplock::platform::harden_process();
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map_or("unknown place".into(), |l| {
            format!("{}:{}", l.file().rsplit(['/', '\\']).next().unwrap_or_default(), l.line())
        });
        *LAST_PANIC.lock() = at;
    }));
    // For the parts of large files. Work on many files has its own threads, see
    // `Disk::pool`.
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
    let _ = rayon::ThreadPoolBuilder::new().num_threads(threads).build_global();

    let (switches, folders): (Vec<_>, Vec<_>) = std::env::args_os().skip(1).partition(|a| a == "--safe-graphics");
    let folder = folders.into_iter().next().map(|arg| {
        // Explorer passes a drive as "E:\", whose \" is read as a quote mark.
        let arg = arg.to_string_lossy();
        PathBuf::from(arg.strip_suffix('"').map_or(arg.to_string(), |a| format!("{a}\\")))
    });
    let work = || {
        let mut result = Ok(());
        // Computers without a graphics driver, such as many virtual machines,
        // have no usable OpenGL. Direct3D 12 always works: Windows brings its own
        // renderer for the processor.
        for renderer in [Renderer::Glow, Renderer::Wgpu] {
            if renderer == Renderer::Glow && !switches.is_empty() {
                continue;
            }
            let started = Cell::new(false);
            result = show_window(renderer, folder.clone(), &started);
            if result.is_ok() || started.get() {
                break;
            }
        }
        result
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    droplock::platform::clear_copied_secret();
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tell(&format!("The window could not be opened: {e}")),
        Err(_) => {
            tell(&format!("{}\n\nYour files are safe. Start Droplock again to go on.", internal_error()));
            std::process::exit(1);
        }
    }
}

/// Runs until the window is closed. Sets `started` once the graphics work.
fn show_window(renderer: Renderer, folder: Option<PathBuf>, started: &Cell<bool>) -> eframe::Result {
    let scale = droplock::platform::text_scale();
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_inner_size([560.0 * scale, 700.0 * scale])
        .with_clamp_size_to_monitor_size(true)
        .with_min_inner_size([460.0, 480.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, centered: true, renderer, ..Default::default() };
    let create = |cc: &eframe::CreationContext<'_>| -> Result<Box<dyn eframe::App>, _> {
        started.set(true);
        Ok(Box::new(app::App::new(cc, folder, scale)))
    };
    eframe::run_native("Droplock", options, Box::new(create))
}
