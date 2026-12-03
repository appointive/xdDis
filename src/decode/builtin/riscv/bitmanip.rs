use super::bits;

pub(super) fn render(word: u32, wide: bool, dest: &str, left: &str, right: &str) -> Option<String> {
    let opcode = word & 0x7f;
    let funct = bits(word, 12, 3);
    let variant = bits(word, 25, 7);
    let immediate = bits(word, 20, 12);
    let (name, third) = match opcode {
        0x33 | 0x3b => {
            let name = match (opcode, variant, funct) {
                (0x33, 0x10, 2) => "sh1add",
                (0x33, 0x10, 4) => "sh2add",
                (0x33, 0x10, 6) => "sh3add",
                (0x33, 0x20, 4) => "xnor",
                (0x33, 0x20, 6) => "orn",
                (0x33, 0x20, 7) => "andn",
                (0x33, 0x05, 4..=7) => ["min", "minu", "max", "maxu"][(funct - 4) as usize],
                (0x33, 0x05, 1..=3) => ["clmul", "clmulr", "clmulh"][(funct - 1) as usize],
                (0x33, 0x07, 5) => "czero.eqz",
                (0x33, 0x07, 7) => "czero.nez",
                (0x33, 0x30, 1) => "rol",
                (0x33, 0x30, 5) => "ror",
                (0x33, 0x14, 1) => "bset",
                (0x33, 0x24, 1) => "bclr",
                (0x33, 0x24, 5) => "bext",
                (0x33, 0x34, 1) => "binv",
                (0x3b, 0x04, 0) if wide => "add.uw",
                (0x3b, 0x10, 2) if wide => "sh1add.uw",
                (0x3b, 0x10, 4) if wide => "sh2add.uw",
                (0x3b, 0x10, 6) if wide => "sh3add.uw",
                (0x3b, 0x30, 1) if wide => "rolw",
                (0x3b, 0x30, 5) if wide => "rorw",
                (0x33, 0x04, 4) if !wide && bits(word, 20, 5) == 0 => {
                    return Some(format!("zext.h {dest}, {left}"));
                }
                (0x3b, 0x04, 4) if wide && bits(word, 20, 5) == 0 => {
                    return Some(format!("zext.h {dest}, {left}"));
                }
                (0x33, 0x04, 4) => "pack",
                (0x33, 0x04, 7) => "packh",
                (0x3b, 0x04, 4) if wide => "packw",
                (0x33, 0x14, 2) => "xperm4",
                (0x33, 0x14, 4) => "xperm8",
                _ => return None,
            };
            (name, right.to_owned())
        }
        0x13 | 0x1b => {
            let unary = match (opcode, funct, immediate) {
                (0x13, 1, 0x600..=0x602) => {
                    Some(["clz", "ctz", "cpop"][(immediate - 0x600) as usize])
                }
                (0x13, 1, 0x604) => Some("sext.b"),
                (0x13, 1, 0x605) => Some("sext.h"),
                (0x13, 5, 0x287) => Some("orc.b"),
                (0x13, 5, 0x687) => Some("brev8"),
                (0x13, 1, 0x08f) if !wide => Some("zip"),
                (0x13, 5, 0x08f) if !wide => Some("unzip"),
                (0x13, 5, 0x698) if !wide => Some("rev8"),
                (0x13, 5, 0x6b8) if wide => Some("rev8"),
                (0x1b, 1, 0x600..=0x602) if wide => {
                    Some(["clzw", "ctzw", "cpopw"][(immediate - 0x600) as usize])
                }
                _ => None,
            };
            if let Some(name) = unary {
                return Some(format!("{name} {dest}, {left}"));
            }
            let width = if wide && (opcode == 0x13 || funct == 1) {
                6
            } else {
                5
            };
            let upper = immediate >> width;
            let name = match (opcode, funct, upper << (width - 5)) {
                (0x13, 5, 0x30) => "rori",
                (0x13, 1, 0x14) => "bseti",
                (0x13, 1, 0x24) => "bclri",
                (0x13, 5, 0x24) => "bexti",
                (0x13, 1, 0x34) => "binvi",
                (0x1b, 5, 0x30) if wide => "roriw",
                (0x1b, 1, 0x04) if wide => "slli.uw",
                _ => return None,
            };
            (name, bits(word, 20, width).to_string())
        }
        _ => return None,
    };
    Some(format!("{name} {dest}, {left}, {third}"))
}
