#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod annotation_dialog;
mod annotations;
mod app;
mod discord;
mod explorer;
mod favorites;
mod graph;
mod listing;
mod load;
mod model;
mod palette;
mod plugin_panel;
mod recovery;
mod search_panel;
mod session;
mod settings;
mod syntax;
mod theme;
mod views;
#[cfg(windows)]
mod window;
mod workbench;

use eframe::egui;
use std::path::PathBuf;

fn main() -> eframe::Result {
    let initial_file = std::env::args_os().nth(1).map(PathBuf::from);
    eframe::run_native(
        "xdDis",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1376.0, 850.0])
                .with_min_inner_size([960.0, 620.0])
                .with_icon(theme::brand_icon())
                .with_decorations(!cfg!(windows)),
            ..Default::default()
        },
        Box::new(move |context| {
            #[cfg(windows)]
            window::round_corners(context);
            Ok(Box::new(app::App::new(context, initial_file)))
        }),
    )
}
