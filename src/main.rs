#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use std::alloc::{GlobalAlloc, Layout, System};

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

fn main() {
    droplock::platform::harden_process();
    // For the parts of large files. Work on many files has its own threads, see
    // `Disk::pool`.
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
    let _ = rayon::ThreadPoolBuilder::new().num_threads(threads).build_global();

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_inner_size([560.0, 700.0])
        .with_min_inner_size([460.0, 480.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    let folder = std::env::args_os().nth(1).map(|arg| {
        // Explorer passes a drive as "E:\", whose \" is read as a quote mark.
        let arg = arg.to_string_lossy();
        PathBuf::from(arg.strip_suffix('"').map_or(arg.to_string(), |a| format!("{a}\\")))
    });
    let result =
        eframe::run_native("Droplock", options, Box::new(|cc| Ok(Box::new(app::App::new(cc, folder)))));
    droplock::platform::clear_copied_secret();
    if let Err(e) = result {
        rfd::MessageDialog::new()
            .set_title("Droplock")
            .set_level(rfd::MessageLevel::Error)
            .set_description(format!("The window could not be opened: {e}"))
            .show();
    }
}
