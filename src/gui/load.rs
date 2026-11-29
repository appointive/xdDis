use super::{model::Workspace, workbench::file_name};
use anyhow::{Result, anyhow};
use eframe::egui::Context;
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
};
use xddis::image::Mode;

pub struct Load {
    pub name: String,
    result: Receiver<Result<Workspace>>,
}

impl Load {
    pub fn start(
        path: PathBuf,
        symbols: Option<PathBuf>,
        mode: Option<Mode>,
        context: &Context,
    ) -> Result<Self> {
        let name = file_name(&path);
        let (sender, result) = mpsc::channel();
        let context = context.clone();
        std::thread::Builder::new()
            .name("xddis-analyzer".into())
            .spawn(move || {
                let result = Workspace::load(path, symbols, mode);
                let _ = sender.send(result);
                context.request_repaint();
            })
            .map_err(|error| anyhow!("Could not start analysis for {name}. {error}"))?;
        Ok(Self { name, result })
    }

    pub fn poll(&self) -> Option<Result<Workspace>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Disconnected) => Some(Err(anyhow!("Analysis was interrupted."))),
            Err(TryRecvError::Empty) => None,
        }
    }
}
