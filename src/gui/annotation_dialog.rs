use super::{
    annotations::{BindingKey, BindingKind, Target, c_words, one_line},
    model::Workspace,
    theme::*,
};
use eframe::egui::{ComboBox, Context, Id, Modal, TextEdit};
use std::collections::BTreeSet;
use xddis::decompile::{DecompiledFunction, is_c_identifier};

struct Choice {
    target: Target,
    label: String,
    original: String,
}

pub struct EditDialog {
    choices: Vec<Choice>,
    reserved: BTreeSet<String>,
    selected: usize,
    value: String,
    focus: bool,
}

pub enum Result {
    Pending,
    Cancel,
    Save(Target, Option<String>),
}

impl EditDialog {
    pub fn single(target: Target, original: String, workspace: &Workspace) -> Self {
        Self::new(
            vec![Choice {
                target,
                label: String::new(),
                original,
            }],
            BTreeSet::new(),
            workspace,
        )
    }

    pub fn bindings(entry: u64, code: &DecompiledFunction, workspace: &Workspace) -> Self {
        let choices = [
            (BindingKind::Argument, &code.parameters),
            (BindingKind::Local, &code.locals),
        ]
        .into_iter()
        .flat_map(|(kind, variables)| {
            variables.iter().map(move |variable| Choice {
                target: Target::Binding(entry, BindingKey::new(kind, variable)),
                label: format!(
                    "{} · {} · {}",
                    kind.label(),
                    variable.name,
                    variable.location
                ),
                original: variable.name.clone(),
            })
        })
        .collect();
        let reserved = code
            .lines
            .iter()
            .flat_map(|line| c_words(&line.text).map(|range| &line.text[range]))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect();
        Self::new(choices, reserved, workspace)
    }

    fn new(choices: Vec<Choice>, reserved: BTreeSet<String>, workspace: &Workspace) -> Self {
        let mut dialog = Self {
            choices,
            reserved,
            selected: 0,
            value: String::new(),
            focus: true,
        };
        dialog.use_current_value(workspace);
        dialog
    }

    fn use_current_value(&mut self, workspace: &Workspace) {
        let choice = &self.choices[self.selected];
        let state = workspace.annotations.read().unwrap();
        self.value = state
            .data
            .value(&choice.target)
            .unwrap_or(&choice.original)
            .to_owned();
    }

    pub fn show(&mut self, context: &Context, workspace: &Workspace) -> Result {
        let result = Modal::new(Id::new("edit-annotation")).show(context, |ui| {
            ui.set_min_width(350.0);
            let title = match &self.choices[self.selected].target {
                Target::Function(_) => "Rename Function",
                Target::Binding(..) => "Rename Argument or Local",
                Target::Comment(_) => "Edit Instruction Comment",
            };
            ui.heading(title);
            if matches!(self.choices[self.selected].target, Target::Binding(..)) {
                let before = self.selected;
                ComboBox::from_id_salt("binding")
                    .width(340.0)
                    .selected_text(&self.choices[self.selected].label)
                    .show_ui(ui, |ui| {
                        for (index, choice) in self.choices.iter().enumerate() {
                            ui.selectable_value(&mut self.selected, index, &choice.label);
                        }
                    });
                if before != self.selected {
                    self.use_current_value(workspace);
                    self.focus = true;
                }
            }
            let choice = &self.choices[self.selected];
            let is_comment = matches!(choice.target, Target::Comment(_));
            if let Target::Comment(address) = choice.target {
                ui.label(mono(format!("Address {address:#x}"), MUTED));
            } else {
                ui.label(muted(format!("Original name · {}", choice.original)));
            }
            let input = ui.add(
                TextEdit::singleline(&mut self.value)
                    .desired_width(350.0)
                    .hint_text(if is_comment {
                        "Comment"
                    } else {
                        "C identifier"
                    }),
            );
            if std::mem::take(&mut self.focus) {
                input.request_focus();
            }
            let normalized = one_line(self.value.trim());
            let value = (!normalized.is_empty() && (is_comment || normalized != choice.original))
                .then_some(normalized);
            let error = value
                .as_deref()
                .and_then(|value| self.validate(workspace, choice, value));
            if let Some(error) = error {
                ui.colored_label(REJECT, error);
            }
            let edited = workspace
                .annotations
                .read()
                .unwrap()
                .data
                .value(&choice.target)
                .is_some();
            let mut action = Result::Pending;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(error.is_none(), eframe::egui::Button::new("Save"))
                    .clicked()
                {
                    action = Result::Save(choice.target.clone(), value.clone());
                }
                let reset = if is_comment {
                    "Remove Comment"
                } else {
                    "Restore Original"
                };
                if ui
                    .add_enabled(edited, eframe::egui::Button::new(reset))
                    .clicked()
                {
                    action = Result::Save(choice.target.clone(), None);
                }
                if ui.button("Cancel").clicked() {
                    action = Result::Cancel;
                }
            });
            let enter =
                input.lost_focus() && ui.input(|input| input.key_pressed(eframe::egui::Key::Enter));
            if enter && error.is_none() {
                return Result::Save(choice.target.clone(), value);
            }
            action
        });
        if matches!(result.inner, Result::Pending) && result.should_close() {
            Result::Cancel
        } else {
            result.inner
        }
    }

    fn validate(
        &self,
        workspace: &Workspace,
        choice: &Choice,
        value: &str,
    ) -> Option<&'static str> {
        if matches!(choice.target, Target::Comment(_)) {
            return None;
        }
        if !is_c_identifier(value) || value.starts_with("__") {
            return Some("Enter a C identifier that is not reserved.");
        }
        let state = workspace.annotations.read().unwrap();
        let collision = match &choice.target {
            Target::Function(address) => {
                state
                    .data
                    .bindings
                    .get(address)
                    .into_iter()
                    .flatten()
                    .any(|rename| rename.name == value)
                    || workspace.report.functions.iter().any(|(other, function)| {
                        other != address
                            && (function.name == value
                                || state
                                    .data
                                    .functions
                                    .get(other)
                                    .is_some_and(|name| name == value))
                    })
            }
            Target::Binding(entry, key) => {
                self.reserved.contains(value)
                    || state
                        .data
                        .bindings
                        .get(entry)
                        .into_iter()
                        .flatten()
                        .any(|rename| rename.key != *key && rename.name == value)
                    || state
                        .data
                        .functions
                        .get(entry)
                        .is_some_and(|name| name == value)
            }
            Target::Comment(_) => false,
        };
        collision.then_some("That name is already in use.")
    }
}
