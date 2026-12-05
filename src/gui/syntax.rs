use super::theme::*;
use eframe::egui::{Color32, FontId, Rect, TextFormat, Ui, pos2, text::LayoutJob};
use xddis::{decode::Flow, image::Mode};

#[derive(Clone, Copy)]
pub enum Language<'a> {
    Assembly {
        flow: Flow,
        mode: Mode,
        target: Option<&'a str>,
        comment: Option<&'a str>,
    },
    C,
    Ir,
}

pub fn paint(ui: &Ui, rect: Rect, text: &str, language: Language<'_>) {
    let painter = ui.painter().with_clip_rect(rect);
    let mut job = LayoutJob::default();
    let mut offset = 0;
    let mut first_word = true;
    while offset < text.len() {
        let rest = &text[offset..];
        let ch = rest.chars().next().unwrap();
        let word = ch.is_ascii_alphanumeric() || ch == '_';
        let size = if rest.starts_with("//") && matches!(language, Language::C) {
            rest.len()
        } else if rest.starts_with("/*") && matches!(language, Language::C) {
            rest.find("*/").map_or(rest.len(), |end| end + 2)
        } else if ch == '"' && matches!(language, Language::C) {
            string_size(rest)
        } else if word {
            let opcode = first_word && matches!(language, Language::Assembly { .. });
            rest.bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_' || opcode && *c == b'.')
                .count()
        } else {
            ch.len_utf8()
        };
        let token = &rest[..size];
        let color = match language {
            Language::Assembly { flow, .. } if word && first_word => match flow {
                Flow::Call { .. } => ACCENT,
                Flow::Conditional { .. } | Flow::Jump { .. } => BLUE,
                Flow::Return | Flow::Stop => AMBER,
                Flow::Next => LAVENDER,
            },
            Language::Assembly { mode, .. } if word && is_register(token, mode) => BLUE,
            Language::Assembly { .. } if ch.is_ascii_digit() => AMBER,
            Language::Assembly { .. } if !word => MUTED,
            Language::C => c_color(token),
            Language::Ir if token == "decode_gap" => AMBER,
            Language::Ir
                if matches!(
                    token,
                    "branch" | "jump" | "jump_indirect" | "ret" | "stop" | "switch" | "flags"
                ) =>
            {
                LAVENDER
            }
            Language::Ir
                if matches!(token, "call" | "call_indirect" | "asm")
                    || token.starts_with("bb_") =>
            {
                ACCENT
            }
            Language::Ir if ch.is_ascii_digit() => AMBER,
            _ => TEXT,
        };
        first_word &= !word;
        job.append(
            token,
            0.0,
            TextFormat {
                font_id: FontId::monospace(14.0),
                color,
                ..Default::default()
            },
        );
        offset += size;
    }
    if let Language::Assembly {
        target, comment, ..
    } = language
    {
        for value in target.into_iter().chain(comment) {
            job.append(
                &format!("  ; {value}"),
                0.0,
                TextFormat {
                    font_id: FontId::monospace(14.0),
                    color: DIM,
                    ..Default::default()
                },
            );
        }
    }
    let galley = painter.layout_job(job);
    painter.galley(
        pos2(rect.left(), rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT,
    );
}

fn string_size(text: &str) -> usize {
    let mut escaped = false;
    for (offset, ch) in text.char_indices().skip(1) {
        if ch == '"' && !escaped {
            return offset + 1;
        }
        escaped = ch == '\\' && !escaped;
    }
    text.len()
}

fn c_color(token: &str) -> Color32 {
    if token.starts_with("/*") || token.starts_with("//") {
        DIM
    } else if token.starts_with('"')
        || token.starts_with(|ch: char| ch.is_ascii_digit())
        || matches!(token, "true" | "false")
    {
        AMBER
    } else if matches!(
        token,
        "return"
            | "if"
            | "else"
            | "for"
            | "while"
            | "do"
            | "break"
            | "continue"
            | "goto"
            | "switch"
            | "case"
            | "default"
    ) {
        LAVENDER
    } else if matches!(
        token,
        "void"
            | "bool"
            | "int"
            | "unsigned"
            | "float"
            | "_Float16"
            | "__fp16"
            | "double"
            | "uintptr_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
    ) {
        BLUE
    } else if matches!(token, "__asm" | "__decode_gap") {
        REJECT
    } else if token.starts_with("__") || token.starts_with("loc_") {
        ACCENT
    } else {
        TEXT
    }
}

fn is_register(word: &str, mode: Mode) -> bool {
    let numbered = |prefix: &str, max: u8| {
        word.strip_prefix(prefix)
            .and_then(|suffix| suffix.parse::<u8>().ok())
            .is_some_and(|index| index <= max)
    };
    match mode {
        Mode::X86 | Mode::X64 => is_x86_register(word),
        Mode::LoongArch64 => numbered("r", 31),
        Mode::Ebpf => numbered("r", 10) || numbered("w", 10),
        Mode::Arm64 => {
            matches!(
                word,
                "sp" | "wsp" | "xzr" | "wzr" | "lr" | "fp" | "nzcv" | "ffr"
            ) || ["x", "w", "b", "h", "s", "d", "q", "v", "z"]
                .into_iter()
                .any(|prefix| numbered(prefix, 31))
                || numbered("p", 15)
        }
        Mode::RiscV32 | Mode::RiscV64 => {
            matches!(word, "zero" | "ra" | "sp" | "gp" | "tp" | "fp")
                || [
                    ("x", 31),
                    ("f", 31),
                    ("v", 31),
                    ("t", 6),
                    ("s", 11),
                    ("a", 7),
                    ("ft", 11),
                    ("fs", 11),
                    ("fa", 7),
                ]
                .into_iter()
                .any(|(prefix, max)| numbered(prefix, max))
        }
    }
}

fn is_x86_register(word: &str) -> bool {
    matches!(
        word,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "rip"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "eip"
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "bp"
            | "sp"
            | "ip"
            | "al"
            | "ah"
            | "bl"
            | "bh"
            | "cl"
            | "ch"
            | "dl"
            | "dh"
            | "sil"
            | "dil"
            | "bpl"
            | "spl"
            | "cs"
            | "ds"
            | "ss"
            | "es"
            | "fs"
            | "gs"
    ) || ["r", "xmm", "ymm", "zmm", "mm", "st", "k", "cr", "dr"]
        .into_iter()
        .any(|prefix| {
            let Some(suffix) = word.strip_prefix(prefix) else {
                return false;
            };
            let suffix = if prefix == "r" {
                suffix.trim_end_matches(['b', 'w', 'd'])
            } else {
                suffix
            };
            !suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_digit())
        })
}
