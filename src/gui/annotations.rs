use super::model::Workspace;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Range};
use xddis::{
    decode::Flow,
    decompile::{DecompiledFunction, Variable, is_c_identifier},
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingKind {
    Argument,
    Local,
}

impl BindingKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Argument => "Argument",
            Self::Local => "Local",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingKey {
    pub kind: BindingKind,
    pub name: String,
    pub location: String,
}

impl BindingKey {
    pub fn new(kind: BindingKind, variable: &Variable) -> Self {
        Self {
            kind,
            name: variable.name.clone(),
            location: variable.location.clone(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BindingRename {
    pub key: BindingKey,
    pub name: String,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Annotations {
    pub functions: BTreeMap<u64, String>,
    pub bindings: BTreeMap<u64, Vec<BindingRename>>,
    pub comments: BTreeMap<u64, String>,
}

#[derive(Clone)]
pub enum Target {
    Function(u64),
    Binding(u64, BindingKey),
    Comment(u64),
}

impl Annotations {
    pub fn value(&self, target: &Target) -> Option<&str> {
        match target {
            Target::Function(address) => self.functions.get(address).map(String::as_str),
            Target::Comment(address) => self.comments.get(address).map(String::as_str),
            Target::Binding(address, key) => self
                .bindings
                .get(address)?
                .iter()
                .find(|rename| rename.key == *key)
                .map(|rename| rename.name.as_str()),
        }
    }

    fn set(&mut self, target: &Target, value: Option<String>) {
        let (map, address) = match target {
            Target::Function(address) => (&mut self.functions, address),
            Target::Comment(address) => (&mut self.comments, address),
            Target::Binding(address, key) => {
                let entries = self.bindings.entry(*address).or_default();
                entries.retain(|rename| rename.key != *key);
                if let Some(name) = value {
                    entries.push(BindingRename {
                        key: key.clone(),
                        name,
                    });
                }
                if entries.is_empty() {
                    self.bindings.remove(address);
                }
                return;
            }
        };
        if let Some(value) = value {
            map.insert(*address, value);
        } else {
            map.remove(address);
        }
    }
}

#[derive(Default)]
pub struct AnnotationState {
    pub data: Annotations,
    pub revision: u64,
    undo: Vec<(Target, Option<String>)>,
}

impl AnnotationState {
    pub fn restore(&mut self, data: Annotations) {
        self.data = data;
        self.revision += 1;
        self.undo.clear();
    }

    pub fn edit(&mut self, target: Target, value: Option<String>) -> bool {
        let old = self.data.value(&target);
        if old == value.as_deref() {
            return false;
        }
        self.undo.push((target.clone(), old.map(str::to_owned)));
        self.data.set(&target, value);
        self.revision += 1;
        true
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn undo(&mut self) -> bool {
        let Some((target, previous)) = self.undo.pop() else {
            return false;
        };
        self.data.set(&target, previous);
        self.revision += 1;
        true
    }
}

pub fn projected_c(
    code: &DecompiledFunction,
    workspace: &Workspace,
    entry: u64,
    annotations: &Annotations,
) -> Vec<String> {
    let names: BTreeMap<_, _> = annotations
        .bindings
        .get(&entry)
        .into_iter()
        .flatten()
        .filter(|rename| is_c_identifier(&rename.name))
        .filter(|rename| {
            let variables = match rename.key.kind {
                BindingKind::Argument => &code.parameters,
                BindingKind::Local => &code.locals,
            };
            variables.iter().any(|variable| {
                variable.name == rename.key.name && variable.location == rename.key.location
            })
        })
        .map(|rename| (rename.key.name.as_str(), rename.name.as_str()))
        .collect();
    let mut notes: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    for (&source, &display) in &code.source_aliases {
        if let Some(comment) = annotations
            .comments
            .get(&source)
            .filter(|_| source != display)
        {
            notes.entry(display).or_default().push(comment);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    code.lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let direct_call = line
                .address
                .and_then(|address| workspace.report.instructions.get(&address))
                .and_then(|instruction| match instruction.flow {
                    Flow::Call {
                        target: Some(target),
                    } => Some(
                        annotations
                            .functions
                            .get(&target)
                            .map(String::as_str)
                            .filter(|name| is_c_identifier(name)),
                    ),
                    _ => None,
                });
            let signature = (index == 0).then(|| {
                (
                    &*code.name,
                    annotations
                        .functions
                        .get(&entry)
                        .map(String::as_str)
                        .filter(|name| is_c_identifier(name)),
                )
            });
            let mut text = rewrite_line(&line.text, &names, signature, direct_call);
            if let Some(address) = line.address.filter(|address| seen.insert(*address)) {
                let direct = annotations.comments.get(&address).map(String::as_str);
                let folded = notes.remove(&address).into_iter().flatten();
                let mut comments = direct.into_iter().chain(folded).peekable();
                if comments.peek().is_some() {
                    text.push_str("  // ");
                    for (index, comment) in comments.enumerate() {
                        if index != 0 {
                            text.push_str(" · ");
                        }
                        text.push_str(&one_line(comment));
                    }
                }
            }
            text
        })
        .collect()
}

pub fn one_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

pub fn c_words(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let bytes = text.as_bytes();
    let mut index = 0;
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    std::iter::from_fn(move || {
        while let Some(&byte) = bytes.get(index) {
            if bytes[index..].starts_with(b"//") {
                return None;
            }
            if bytes[index..].starts_with(b"/*") {
                let end = bytes[index + 2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")?;
                index += end + 4;
            } else if matches!(byte, b'"' | b'\'') {
                index += 1;
                let mut escaped = false;
                while let Some(&ch) = bytes.get(index) {
                    index += 1;
                    if ch == byte && !escaped {
                        break;
                    }
                    escaped = ch == b'\\' && !escaped;
                }
            } else if word(byte) {
                let start = index;
                while bytes.get(index).is_some_and(|&ch| word(ch)) {
                    index += 1;
                }
                return Some(start..index);
            } else {
                index += 1;
            }
        }
        None
    })
}

fn rewrite_line(
    line: &str,
    names: &BTreeMap<&str, &str>,
    signature: Option<(&str, Option<&str>)>,
    direct_call: Option<Option<&str>>,
) -> String {
    if names.is_empty()
        && signature.and_then(|(_, rename)| rename).is_none()
        && direct_call.flatten().is_none()
    {
        return line.to_owned();
    }
    let mut output = String::with_capacity(line.len());
    let mut end = 0;
    let mut previous = "";
    for word in c_words(line) {
        let token = &line[word.clone()];
        let before = line[..word.start].trim_end();
        let after = line[word.end..].trim_start();
        let call_target =
            direct_call.filter(|_| before.ends_with("__call(") && after.starts_with(");"));
        let function = signature.filter(|(name, _)| token == *name && after.starts_with('('));
        let field = before.ends_with('.') || before.ends_with("->");
        let tag = matches!(previous, "struct" | "union" | "enum");
        let member = if let Some(callee) = call_target {
            callee
        } else if let Some((_, function_rename)) = function {
            function_rename
        } else if field || tag {
            None
        } else {
            names.get(token).copied()
        };
        if let Some(replacement) = member {
            output.push_str(&line[end..word.start]);
            output.push_str(replacement);
            end = word.end;
        }
        previous = token;
    }
    output.push_str(&line[end..]);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renames_identifiers_without_rewriting_fields_literals_comments_or_other_calls() {
        let names = BTreeMap::from([("value", "total")]);
        let render = |text, direct_call| rewrite_line(text, &names, None, direct_call);
        assert_eq!(
            render("value = item.value + value2; // value", None),
            "total = item.value + value2; // value"
        );
        assert_eq!(
            render("__asm(\"value\"); /* value */", None),
            "__asm(\"value\"); /* value */"
        );
        assert_eq!(render("__call(value);", None), "__call(total);");
        assert_eq!(render("__call(value);", Some(None)), "__call(value);");
        assert_eq!(
            render("__call(value);", Some(Some("calculate"))),
            "__call(calculate);"
        );
    }
}
