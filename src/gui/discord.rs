use super::{settings, theme::*};
use anyhow::{Context as _, Result};
use discord_rich_presence::{DiscordIpc, DiscordIpcClient, activity};
use eframe::egui::{self, Context, Id, Modal, TextEdit};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const OFFICIAL_APPLICATION_ID: &str = "1578471680974528622";
const LOGO_ASSET: &str = "xddis";
const GITHUB_URL: &str = "https://github.com/appointive/xdDis";
const CONNECT_RETRY: Duration = Duration::from_secs(1);
const NAVIGATION_INTERVAL: Duration = Duration::from_millis(750);
const UPDATE_INTERVAL: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const UPDATE_WINDOW: Duration = Duration::from_secs(20);
const MAX_UPDATES_PER_WINDOW: usize = 5;
const MAX_ACTIVITY_TEXT: usize = 128;

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Preferences {
    enabled: bool,
    application_id: String,
}

impl Preferences {
    fn load() -> Self {
        let configured = settings::data_directory()
            .and_then(|path| std::fs::read(path.join("discord.json")).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let runtime_id = std::env::var("XDDIS_DISCORD_APP_ID").ok();
        Self::resolve(
            configured,
            runtime_id.as_deref(),
            option_env!("XDDIS_DISCORD_APP_ID"),
        )
    }

    fn resolve(
        configured: Option<Self>,
        runtime_id: Option<&str>,
        embedded_id: Option<&str>,
    ) -> Self {
        let default_id = [runtime_id, embedded_id]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|id| valid_id(id))
            .unwrap_or(OFFICIAL_APPLICATION_ID);
        if let Some(mut configured) = configured {
            if !valid_id(&configured.application_id) {
                configured.application_id = default_id.into();
            }
            configured
        } else {
            Self {
                enabled: true,
                application_id: default_id.into(),
            }
        }
    }

    fn save(&self) -> Result<()> {
        let directory =
            settings::data_directory().context("No xdDis settings directory available.")?;
        std::fs::create_dir_all(&directory)?;
        settings::write_json(&directory.join("discord.json"), self)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.bytes().all(|byte| byte.is_ascii_digit())
        && id.parse::<u64>().is_ok_and(|value| value > 0)
}

#[derive(Clone, PartialEq, Eq)]
pub struct Presence {
    pub details: &'static str,
    pub binary: Option<BinaryContext>,
    pub function: Option<FunctionContext>,
    pub focus_function: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BinaryContext {
    pub name: String,
    pub platform: Option<(&'static str, &'static str)>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct FunctionContext {
    pub address: u64,
    pub name: String,
}

impl Presence {
    pub const IDLE: Self = Self {
        details: "Ready to analyze a binary",
        binary: None,
        function: None,
        focus_function: false,
    };

    fn same_selection(&self, other: &Self) -> bool {
        // Loading can add platform metadata without changing the open file.
        self.binary.as_ref().map(|binary| &binary.name)
            == other.binary.as_ref().map(|binary| &binary.name)
            && self.function == other.function
            && self.focus_function == other.focus_function
    }

    pub(super) fn activity(&self, start: i64) -> activity::Activity<'static> {
        use activity::StatusDisplayType;

        let binary = self.binary.as_ref().map(BinaryContext::status);
        let function = self.function.as_ref().map(FunctionContext::status);
        let (status_display, logo_text) = if binary.is_some() || function.is_some() {
            (StatusDisplayType::Details, self.details)
        } else {
            (StatusDisplayType::Name, "xdDis")
        };
        // Keep the compact status and the first line of the card in sync.
        let (details, state) = match (binary, function) {
            (Some(binary), Some(function)) if !self.focus_function => (binary, Some(function)),
            (binary, Some(function)) => (function, binary),
            (Some(binary), None) => (binary, Some(self.details.to_owned())),
            (None, None) => (self.details.to_owned(), None),
        };
        let mut output = activity::Activity::new()
            .activity_type(activity::ActivityType::Playing)
            .status_display_type(status_display)
            .details(details)
            .assets(
                activity::Assets::new()
                    .large_image(LOGO_ASSET)
                    .large_text(logo_text),
            )
            .buttons(vec![activity::Button::new("GitHub", GITHUB_URL)])
            .timestamps(activity::Timestamps::new().start(start));
        if let Some(state) = state {
            output = output.state(state);
        }
        output
    }
}

impl FunctionContext {
    fn status(&self) -> String {
        // Keep the address visible when Discord clips long symbol names.
        let prefix = format!("{:#x} · ", self.address);
        let name = activity_name(&self.name, "Unnamed function");
        let name = truncate_name(&name, MAX_ACTIVITY_TEXT - prefix.len());
        format!("{prefix}{name}")
    }
}

impl BinaryContext {
    fn status(&self) -> String {
        let platform = self.platform.map_or_else(String::new, |(format, arch)| {
            format!(" · {format} · {arch}")
        });
        let name = activity_name(&self.name, "Unknown file");
        let name = truncate_name(&name, MAX_ACTIVITY_TEXT - platform.len());
        if platform.is_empty() && name.chars().nth(1).is_none() {
            // Discord rejects activity fields shorter than two characters.
            format!("File {name}")
        } else {
            format!("{name}{platform}")
        }
    }
}

fn activity_name(name: &str, fallback: &str) -> String {
    let cleaned: String = name.chars().filter(|ch| !ch.is_control()).collect();
    let name = cleaned.trim();
    if name.is_empty() { fallback } else { name }.to_owned()
}

fn truncate_name(name: &str, limit: usize) -> std::borrow::Cow<'_, str> {
    if name.len() <= limit {
        return name.into();
    }
    let mut end = limit - '…'.len_utf8();
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &name[..end]).into()
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Status {
    #[default]
    Waiting,
    Active,
    Rejected,
}

#[derive(Default)]
pub struct Discord {
    preferences: Preferences,
    worker: Option<Sender<Presence>>,
    last: Option<Presence>,
    status: Arc<Mutex<Status>>,
    editor: Option<Preferences>,
    error: Option<String>,
}

impl Discord {
    pub fn load() -> Self {
        Self {
            preferences: Preferences::load(),
            ..Self::default()
        }
    }

    pub fn open_settings(&mut self) {
        self.editor = Some(self.preferences.clone());
        self.error = None;
    }

    pub fn editing(&self) -> bool {
        self.editor.is_some()
    }

    pub fn show(&mut self, context: &Context) {
        let Some(editor) = &mut self.editor else {
            return;
        };
        let status = if self.preferences.enabled {
            match *self.status.lock().unwrap() {
                Status::Waiting => "Waiting for the Discord desktop app",
                Status::Active => "Activity shared with Discord",
                Status::Rejected => "Discord rejected the activity. Check the Application ID.",
            }
        } else {
            "Rich Presence is off"
        };
        let modal = Modal::new(Id::new("discord-presence")).show(context, |ui| {
            ui.set_min_width(360.0);
            ui.heading("Discord Rich Presence");
            ui.label(muted(status));
            ui.checkbox(&mut editor.enabled, "Share xdDis activity");
            ui.label("Discord Application ID");
            ui.add(
                TextEdit::singleline(&mut editor.application_id)
                    .desired_width(360.0)
                    .char_limit(20),
            );
            ui.hyperlink_to(
                "Discord Developer Portal",
                "https://discord.com/developers/applications",
            );
            ui.label(muted(
                "Shares the binary file name, selected function name and address, and current activity.",
            ));
            if let Some(error) = &self.error {
                ui.colored_label(REJECT, error);
            }
            ui.horizontal(|ui| {
                let ready = !editor.enabled || valid_id(editor.application_id.trim());
                let save = ui.add_enabled(ready, egui::Button::new("Apply")).clicked();
                let cancel = ui.button("Cancel").clicked();
                (save, cancel)
            })
            .inner
        });
        if modal.inner.0 {
            editor.application_id = editor.application_id.trim().to_owned();
            if let Err(error) = editor.save() {
                self.error = Some(format!("Could not save Discord settings. {error:#}"));
                return;
            }
            let updated = self.editor.take().unwrap();
            if self.preferences != updated {
                self.worker = None;
                self.last = None;
                self.status = Arc::default();
                self.preferences = updated;
            }
        } else if modal.inner.1 || modal.should_close() {
            self.editor = None;
        }
    }

    pub fn update(&mut self, presence: Presence, context: &Context) {
        if !self.preferences.enabled || !valid_id(&self.preferences.application_id) {
            return;
        }
        if self.worker.is_none() {
            let (sender, receiver) = mpsc::channel();
            let application_id = self.preferences.application_id.clone();
            let status = Arc::clone(&self.status);
            let context = context.clone();
            if std::thread::Builder::new()
                .name("xddis-discord".into())
                .spawn(move || {
                    run(
                        || {
                            let mut client = DiscordIpcClient::new(&application_id);
                            client.connect().is_ok().then_some(client)
                        },
                        receiver,
                        &status,
                        &context,
                    );
                })
                .is_err()
            {
                return;
            }
            self.worker = Some(sender);
        }
        if self.last.as_ref() != Some(&presence) {
            if self.worker.as_ref().unwrap().send(presence.clone()).is_ok() {
                self.last = Some(presence);
            } else {
                self.worker = None;
                self.last = None;
            }
        }
    }
}

fn run<Client: DiscordIpc>(
    mut connect: impl FnMut() -> Option<Client>,
    updates: Receiver<Presence>,
    status: &Mutex<Status>,
    context: &Context,
) {
    let Ok(mut desired) = updates.recv() else {
        return;
    };
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut connection = None;
    let mut last_sent: Option<(Presence, Instant)> = None;
    let mut attempts = VecDeque::with_capacity(MAX_UPDATES_PER_WINDOW);
    let mut reconnect_at = Instant::now();
    let mut current = Status::Waiting;
    loop {
        if connection.is_none() && Instant::now() >= reconnect_at {
            connection = connect();
            last_sent = None;
            if connection.is_none() {
                reconnect_at = Instant::now() + CONNECT_RETRY;
                current = Status::Waiting;
            }
        }
        // The current view may have changed while waiting for Discord's handshake.
        if let Some(latest) = updates.try_iter().last() {
            desired = latest;
        }
        let mut deadline = reconnect_at;
        if let Some(client) = &mut connection {
            let now = Instant::now();
            while attempts
                .front()
                .is_some_and(|sent_at| now >= *sent_at + UPDATE_WINDOW)
            {
                attempts.pop_front();
            }
            deadline = activity_deadline(last_sent.as_ref(), &desired, &attempts, now);
            if now >= deadline {
                attempts.push_back(now);
                current = publish(client, &desired, start);
                let now = Instant::now();
                if current == Status::Active {
                    last_sent = Some((desired.clone(), now));
                    deadline = now + REFRESH_INTERVAL;
                } else {
                    connection = None;
                    reconnect_at = now + CONNECT_RETRY;
                    deadline = reconnect_at;
                }
            }
        }
        {
            let mut status = status.lock().unwrap();
            if *status != current {
                *status = current;
                context.request_repaint();
            }
        }
        match updates.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(presence) => desired = presence,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if let Some(mut client) = connection {
                    let _ = client.clear_activity();
                    let _ = client.close();
                }
                return;
            }
        }
    }
}

fn activity_deadline(
    last_sent: Option<&(Presence, Instant)>,
    desired: &Presence,
    attempts: &VecDeque<Instant>,
    now: Instant,
) -> Instant {
    let next_update = last_sent.map_or(now, |(last, sent_at)| {
        let delay = if last == desired {
            REFRESH_INTERVAL
        } else if last.same_selection(desired) {
            UPDATE_INTERVAL
        } else {
            NAVIGATION_INTERVAL
        };
        *sent_at + delay
    });
    if attempts.len() == MAX_UPDATES_PER_WINDOW {
        next_update.max(attempts[0] + UPDATE_WINDOW)
    } else {
        next_update
    }
}

fn publish(client: &mut impl DiscordIpc, presence: &Presence, start: i64) -> Status {
    if client.set_activity(presence.activity(start)).is_err() {
        return Status::Waiting;
    }
    for _ in 0..8 {
        let Ok((opcode, payload)) = client.recv() else {
            return Status::Waiting;
        };
        match opcode {
            1 if payload.get("evt").and_then(serde_json::Value::as_str) == Some("ERROR") => {
                return Status::Rejected;
            }
            1 if payload.get("cmd").and_then(serde_json::Value::as_str) == Some("SET_ACTIVITY") => {
                return Status::Active;
            }
            2 => return Status::Rejected,
            3 if client.send(payload, 4).is_err() => return Status::Waiting,
            _ => {}
        }
    }
    Status::Waiting
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_rich_presence::error::Error;
    use serde_json::{Value, json};

    #[derive(Default)]
    struct MockIpc {
        sent: Vec<(u8, Value)>,
        replies: VecDeque<(u32, Value)>,
        observed: Option<Sender<Value>>,
    }

    impl DiscordIpc for MockIpc {
        fn get_client_id(&self) -> &str {
            "123456789012345678"
        }
        fn connect_ipc(&mut self) -> std::result::Result<(), Error> {
            Ok(())
        }
        fn close(&mut self) -> std::result::Result<(), Error> {
            Ok(())
        }
        fn read(&mut self, _: &mut [u8]) -> std::result::Result<(), Error> {
            unreachable!()
        }
        fn write(&mut self, _: &[u8]) -> std::result::Result<(), Error> {
            unreachable!()
        }
        fn send(&mut self, message: Value, opcode: u8) -> std::result::Result<(), Error> {
            if let Some(observer) = &self.observed {
                let _ = observer.send(message.clone());
            }
            self.sent.push((opcode, message));
            Ok(())
        }
        fn recv(&mut self) -> std::result::Result<(u32, Value), Error> {
            Ok(self.replies.pop_front().unwrap())
        }
    }

    #[test]
    fn official_identity_enables_presence_on_a_clean_install() {
        let official = Preferences::resolve(None, None, None);
        assert!(official.enabled);
        assert!(valid_id(OFFICIAL_APPLICATION_ID));
        assert_eq!(official.application_id, OFFICIAL_APPLICATION_ID);

        let id = "123456789012345678";
        let fresh = Preferences::resolve(None, Some(""), Some(id));
        assert!(fresh.enabled);
        assert_eq!(fresh.application_id, id);

        let opted_out = Preferences::resolve(Some(Preferences::default()), None, Some(id));
        assert!(!opted_out.enabled);
        assert_eq!(opted_out.application_id, id);
    }

    #[test]
    fn publishes_the_startup_presence_when_discord_opens_later() {
        let (updates, receiver) = mpsc::channel();
        let (observed, activity) = mpsc::channel();
        updates.send(Presence::IDLE).unwrap();
        let worker = std::thread::spawn(move || {
            let mut first_attempt = true;
            run(
                || {
                    if std::mem::take(&mut first_attempt) {
                        None
                    } else {
                        Some(MockIpc {
                            replies: VecDeque::from([(1, json!({"cmd": "SET_ACTIVITY"}))]),
                            observed: Some(observed.clone()),
                            ..MockIpc::default()
                        })
                    }
                },
                receiver,
                &Mutex::new(Status::Waiting),
                &Context::default(),
            );
        });
        let initial = activity.recv_timeout(Duration::from_secs(4)).unwrap();
        let activity = &initial["args"]["activity"];
        assert_eq!(activity["details"], Presence::IDLE.details);
        assert_eq!(activity["status_display_type"], 0);
        assert!(activity.get("state").is_none());
        drop(updates);
        worker.join().unwrap();
    }

    #[test]
    fn publishes_new_binaries_promptly_and_keeps_the_latest_selection() {
        let (updates, receiver) = mpsc::channel();
        let (observed, activities) = mpsc::channel();
        updates.send(Presence::IDLE).unwrap();
        let worker = std::thread::spawn(move || {
            run(
                || {
                    Some(MockIpc {
                        replies: (0..4)
                            .map(|_| (1, json!({"cmd": "SET_ACTIVITY"})))
                            .collect(),
                        observed: Some(observed.clone()),
                        ..MockIpc::default()
                    })
                },
                receiver,
                &Mutex::new(Status::Waiting),
                &Context::default(),
            );
        });
        let initial = activities.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(
            initial["args"]["activity"]["details"],
            Presence::IDLE.details
        );

        let mut presence = Presence {
            details: "Analyzing a binary",
            binary: Some(BinaryContext {
                name: "sample.exe".into(),
                platform: None,
            }),
            function: None,
            focus_function: false,
        };
        updates.send(presence.clone()).unwrap();
        let opened = activities.recv_timeout(Duration::from_secs(3)).unwrap();
        let activity = &opened["args"]["activity"];
        assert_eq!(activity["details"], "sample.exe");
        assert_eq!(activity["state"], "Analyzing a binary");
        assert_eq!(activity["status_display_type"], 2);

        presence.details = "Disassembling a function";
        presence.focus_function = true;
        presence.function = Some(FunctionContext {
            address: 0x401000,
            name: "entry".into(),
        });
        updates.send(presence.clone()).unwrap();
        presence.function = Some(FunctionContext {
            address: 0x401020,
            name: "dispatch_event".into(),
        });
        updates.send(presence.clone()).unwrap();

        let selected = activities.recv_timeout(Duration::from_secs(3)).unwrap();
        let activity = &selected["args"]["activity"];
        assert_eq!(activity["details"], "0x401020 · dispatch_event");
        assert_eq!(activity["state"], "sample.exe");
        assert_eq!(activity["status_display_type"], 2);

        presence.details = "Analyzing a binary";
        presence.binary.as_mut().unwrap().name = "second.elf".into();
        presence.function = None;
        presence.focus_function = false;
        updates.send(presence).unwrap();
        let reopened = activities.recv_timeout(Duration::from_secs(3)).unwrap();
        let activity = &reopened["args"]["activity"];
        assert_eq!(activity["details"], "second.elf");
        assert_eq!(activity["state"], "Analyzing a binary");
        assert_eq!(activity["status_display_type"], 2);
        drop(updates);
        worker.join().unwrap();
    }

    #[test]
    fn navigation_updates_respect_the_rolling_send_limit_after_reconnect() {
        let start = Instant::now();
        let attempts: VecDeque<_> = (0..MAX_UPDATES_PER_WINDOW)
            .map(|index| start + Duration::from_secs(index as u64))
            .collect();
        let now = start + Duration::from_secs(5);
        let deadline = activity_deadline(None, &Presence::IDLE, &attempts, now);
        assert_eq!(deadline, start + UPDATE_WINDOW);
    }

    #[test]
    fn publishes_branded_activity_and_handles_discord_replies() {
        let mut ipc = MockIpc {
            replies: VecDeque::from([
                (3, json!({"ping": true})),
                (1, json!({"cmd": "SET_ACTIVITY", "evt": null})),
                (1, json!({"cmd": "SET_ACTIVITY", "evt": "ERROR"})),
            ]),
            ..MockIpc::default()
        };
        let presence = Presence {
            details: "Exploring a control-flow graph",
            binary: Some(BinaryContext {
                name: "fixture.elf".into(),
                platform: Some(("ELF", "AArch64")),
            }),
            function: Some(FunctionContext {
                name: "dispatch_event".into(),
                address: 0x401000,
            }),
            focus_function: true,
        };
        assert!(publish(&mut ipc, &presence, 123) == Status::Active);
        assert_eq!(ipc.sent[0].0, 1);
        assert_eq!(ipc.sent[0].1["cmd"], "SET_ACTIVITY");
        assert_eq!(
            ipc.sent[0].1["args"]["activity"],
            json!({
                "type": 0, "status_display_type": 2,
                "details": "0x401000 · dispatch_event",
                "state": "fixture.elf · ELF · AArch64",
                "timestamps": {"start": 123},
                "assets": {"large_image": "xddis", "large_text": "Exploring a control-flow graph"},
                "buttons": [{"label": "GitHub", "url": "https://github.com/appointive/xdDis"}]
            })
        );
        assert_eq!(ipc.sent[1], (4, json!({"ping": true})));
        assert!(publish(&mut ipc, &presence, 123) == Status::Rejected);
    }

    #[test]
    fn shows_the_binary_in_the_compact_status_while_it_loads() {
        let mut presence = Presence {
            details: "Analyzing a binary",
            binary: Some(BinaryContext {
                name: "sample.exe".into(),
                platform: None,
            }),
            function: None,
            focus_function: false,
        };
        let payload = serde_json::to_value(presence.activity(123)).unwrap();
        assert_eq!(payload["status_display_type"], 2);
        assert_eq!(payload["details"], "sample.exe");
        assert_eq!(payload["state"], "Analyzing a binary");

        presence.binary.as_mut().unwrap().platform = Some(("PE", "x86-64"));
        presence.details = "Browsing an analysis workspace";
        let payload = serde_json::to_value(presence.activity(123)).unwrap();
        assert_eq!(payload["status_display_type"], 2);
        assert_eq!(payload["details"], "sample.exe · PE · x86-64");
        assert_eq!(payload["state"], "Browsing an analysis workspace");

        let binary = presence.binary.as_mut().unwrap();
        binary.name = " 界 ".into();
        binary.platform = None;
        let payload = serde_json::to_value(presence.activity(123)).unwrap();
        assert_eq!(payload["details"], "File 界");
    }

    #[test]
    fn shortens_long_names_and_preserves_the_full_address() {
        let presence = Presence {
            details: "Inspecting lifted IR",
            binary: Some(BinaryContext {
                name: format!("\n{}", "界".repeat(80)),
                platform: Some(("ELF", "AArch64")),
            }),
            function: Some(FunctionContext {
                name: format!("\t{}", "損".repeat(80)),
                address: u64::MAX,
            }),
            focus_function: true,
        };
        let payload = serde_json::to_value(presence.activity(123)).unwrap();
        let state = payload["state"].as_str().unwrap();
        let details = payload["details"].as_str().unwrap();
        assert!(state.len() <= MAX_ACTIVITY_TEXT);
        assert!(details.len() <= MAX_ACTIVITY_TEXT);
        assert!(!state.contains('\n') && !details.contains('\t'));
        let function = details.strip_prefix("0xffffffffffffffff · ").unwrap();
        assert!(function.starts_with('損') && function.ends_with('…'));
        let binary = state.strip_suffix(" · ELF · AArch64").unwrap();
        assert!(binary.starts_with('界') && binary.ends_with('…'));
    }
}
