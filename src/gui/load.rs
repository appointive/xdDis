use super::{model::Workspace, workbench::file_name};
use anyhow::{Result, anyhow};
use eframe::egui::Context;
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc, Weak,
        mpsc::{self, Receiver, TryRecvError},
    },
};
use xddis::image::Mode;

const VIEW_CACHE_SIZE: usize = 4;
type ViewResult<T> = Result<Option<T>, String>;

pub enum ViewStatus<'a, T> {
    Waiting,
    Ready(&'a mut T),
    Unavailable,
    Failed(&'a str),
}

struct ViewJob<T> {
    workspace: Weak<Workspace>,
    entry: u64,
    result: Receiver<Option<T>>,
}

pub struct ViewLoad<T> {
    workspace: Weak<Workspace>,
    cache: VecDeque<(u64, ViewResult<T>)>,
    job: Option<ViewJob<T>>,
}

impl<T> Default for ViewLoad<T> {
    fn default() -> Self {
        Self {
            workspace: Weak::new(),
            cache: VecDeque::new(),
            job: None,
        }
    }
}

impl<T: Send + 'static> ViewLoad<T> {
    pub fn clear(&mut self) {
        self.cache.clear();
        // Keep one worker per view during rapid changes of function or image.
        self.workspace = Weak::new();
    }

    pub fn update(
        &mut self,
        workspace: &Arc<Workspace>,
        entry: u64,
        context: &Context,
        prepare: impl FnOnce(&Workspace, u64) -> Option<T> + Send + 'static,
    ) -> ViewStatus<'_, T> {
        let identity = Arc::downgrade(workspace);
        if !self.workspace.ptr_eq(&identity) {
            self.cache.clear();
            self.workspace = identity.clone();
        }
        if let Some(job) = &self.job {
            let finished = match job.result.try_recv() {
                Ok(result) => Some(Ok(result)),
                Err(TryRecvError::Disconnected) => {
                    Some(Err("View preparation was interrupted.".into()))
                }
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = finished {
                let address = job.entry;
                let current_workspace = job.workspace.ptr_eq(&identity);
                self.job = None;
                if current_workspace {
                    self.cache.push_front((address, result));
                    self.cache.truncate(VIEW_CACHE_SIZE);
                }
            }
        }
        if let Some(index) = self.cache.iter().position(|(address, _)| *address == entry) {
            if let Some(view) = self.cache.remove(index) {
                self.cache.push_front(view);
            }
            return match &mut self.cache[0].1 {
                Ok(Some(view)) => ViewStatus::Ready(view),
                Ok(None) => ViewStatus::Unavailable,
                Err(error) => ViewStatus::Failed(error),
            };
        }
        if self.job.is_none() {
            let (sender, result) = mpsc::channel();
            let workspace = Arc::clone(workspace);
            let context = context.clone();
            let worker = std::thread::Builder::new()
                .name("xddis-view".into())
                .spawn(move || {
                    let view = prepare(&workspace, entry);
                    if sender.send(view).is_ok() {
                        context.request_repaint();
                    }
                });
            match worker {
                Ok(_) => {
                    self.job = Some(ViewJob {
                        workspace: identity,
                        entry,
                        result,
                    })
                }
                Err(error) => {
                    self.cache
                        .push_front((entry, Err(format!("Could not prepare view. {error}"))));
                    self.cache.truncate(VIEW_CACHE_SIZE);
                    if let Err(message) = &self.cache[0].1 {
                        return ViewStatus::Failed(message);
                    }
                }
            }
        }
        ViewStatus::Waiting
    }
}
pub struct Load {
    pub name: String,
    result: Receiver<Result<Workspace>>,
}

impl Load {
    pub fn start(
        path: PathBuf,
        symbols: Option<PathBuf>,
        mode: Option<Mode>,
        expected: Option<[u8; 32]>,
        context: &Context,
    ) -> Result<Self> {
        let name = file_name(&path);
        let (sender, result) = mpsc::channel();
        let context = context.clone();
        std::thread::Builder::new()
            .name("xddis-analyzer".into())
            .spawn(move || {
                let result = Workspace::load(path, symbols, mode, expected);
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

#[cfg(test)]
mod tests {
    use super::*;
    use xddis::image::Image;

    #[test]
    fn a_result_from_another_workspace_cannot_replace_the_current_view() {
        let make_workspace = || {
            Arc::new(
                Workspace::from_image(
                    "fixture.bin".into(),
                    Image::raw(&[0xc3], Mode::X64, 0x1000).unwrap(),
                )
                .unwrap(),
            )
        };
        let old = make_workspace();
        let current = make_workspace();
        let context = Context::default();
        let (sender, result) = mpsc::channel();
        let mut loader = ViewLoad {
            job: Some(ViewJob {
                workspace: Arc::downgrade(&old),
                entry: 0x1000,
                result,
            }),
            ..ViewLoad::default()
        };
        assert!(matches!(
            loader.update(&current, 0x1000, &context, |_, _| Some(7)),
            ViewStatus::Waiting
        ));
        sender.send(Some(1)).unwrap();
        assert!(matches!(
            loader.update(&current, 0x1000, &context, |_, _| Some(7)),
            ViewStatus::Waiting
        ));
        assert!(
            loader
                .job
                .unwrap()
                .workspace
                .ptr_eq(&Arc::downgrade(&current))
        );
    }

    #[test]
    fn revisiting_a_view_keeps_its_state_and_protects_it_from_eviction() {
        let workspace = Arc::new(
            Workspace::from_image(
                "fixture.bin".into(),
                Image::raw(&[0xc3], Mode::X64, 0x1000).unwrap(),
            )
            .unwrap(),
        );
        let context = Context::default();
        let (sender, result) = mpsc::channel();
        let mut loader = ViewLoad {
            workspace: Arc::downgrade(&workspace),
            cache: (1..=4).map(|entry| (entry, Ok(Some(entry)))).collect(),
            job: Some(ViewJob {
                workspace: Arc::downgrade(&workspace),
                entry: 5,
                result,
            }),
        };
        let ViewStatus::Ready(view) = loader.update(&workspace, 4, &context, |_, _| None) else {
            panic!("expected cached view");
        };
        *view = 40;
        sender.send(Some(5)).unwrap();
        assert!(matches!(
            loader.update(&workspace, 4, &context, |_, _| None),
            ViewStatus::Ready(&mut 40)
        ));
        assert_eq!(
            loader
                .cache
                .iter()
                .map(|(entry, _)| *entry)
                .collect::<Vec<_>>(),
            [4, 5, 1, 2]
        );
    }
}
