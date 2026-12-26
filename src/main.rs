#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use std::path::PathBuf;

fn main() {
    // More threads than this only make hard disks and USB sticks slower.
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
    if let Err(e) = result {
        rfd::MessageDialog::new()
            .set_title("Droplock")
            .set_level(rfd::MessageLevel::Error)
            .set_description(format!("The window could not be opened: {e}"))
            .show();
    }
}
