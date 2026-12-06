mod dwarf;
mod records;
pub(crate) use records::BitfieldAccess;
use records::RecordLayout;
mod ms_pdb;

use crate::decode::x86::Register;
use anyhow::{Context, Result, bail, ensure};
use object::{Architecture, BinaryFormat, Object, ObjectKind};
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::{
    decompile::ValueType,
    image::{Image, Mode, native_slice},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugFormat {
    Pdb,
    Dwarf,
}

impl fmt::Display for DebugFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Pdb => "PDB",
            Self::Dwarf => "DWARF",
        })
    }
}

#[derive(Debug)]
pub struct DebugSymbols {
    pub format: DebugFormat,
    pub path: PathBuf,
    functions: BTreeMap<u64, DebugEntry>,
}

#[derive(Debug)]
struct DebugEntry {
    function: DebugFunction,
    default_calling_convention: bool,
}

impl DebugSymbols {
    pub fn load(image_path: &Path, bytes: &[u8], explicit: Option<&Path>) -> Result<Option<Self>> {
        Self::read(image_path, bytes, explicit, None)
    }

    pub fn load_for_mode(
        image_path: &Path,
        bytes: &[u8],
        explicit: Option<&Path>,
        mode: Mode,
    ) -> Result<Option<Self>> {
        Self::read(
            image_path,
            bytes,
            explicit,
            Some(mode.object_architecture()),
        )
    }

    fn read(
        image_path: &Path,
        bytes: &[u8],
        explicit: Option<&Path>,
        architecture: Option<object::Architecture>,
    ) -> Result<Option<Self>> {
        let (slice, _) = native_slice(bytes, architecture)?;
        let image = object::File::parse(slice)?;
        if image.architecture() == Architecture::Bpf && image.kind() == ObjectKind::Relocatable {
            // DWARF section addresses need the same relocation as the synthetic image layout.
            ensure!(
                explicit.is_none(),
                "external debug information for relocatable eBPF objects is unsupported"
            );
            return Ok(None);
        }
        let codeview = image.pdb_info()?;
        if let Some(path) = explicit {
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pdb"))
            {
                let codeview = codeview.context(
                    "the executable has no CodeView identifier to match against this PDB",
                )?;
                return Self::pdb(path, &image, codeview).map(Some);
            }
            let symbol_file = if path.is_dir() {
                dsym_file(path, image_path).context("invalid dSYM bundle")?
            } else {
                path.to_owned()
            };
            return Self::separate_dwarf(&symbol_file, &image, bytes).map(Some);
        }

        if let Some(codeview) = codeview {
            if let Some(name) = safe_basename(codeview.path()) {
                let pdb = image_path.with_file_name(name);
                if pdb.is_file() {
                    return Self::pdb(&pdb, &image, codeview).map(Some);
                }
            }
        }
        if let Some(functions) = dwarf::read(&image)? {
            if !functions.is_empty() {
                return Ok(Some(Self {
                    format: DebugFormat::Dwarf,
                    path: image_path.to_owned(),
                    functions,
                }));
            }
        }
        if let Some((name, _)) = image.gnu_debuglink()? {
            if let Some(name) = safe_basename(name) {
                let sibling = image_path.with_file_name(&name);
                let debug = sibling.with_file_name(".debug").join(name);
                for path in [sibling, debug] {
                    if path.is_file() && path != image_path {
                        return Self::separate_dwarf(&path, &image, bytes).map(Some);
                    }
                }
            }
        }
        if image.format() == BinaryFormat::MachO {
            let mut bundle = image_path.as_os_str().to_os_string();
            bundle.push(".dSYM");
            if let Some(path) = dsym_file(Path::new(&bundle), image_path) {
                if path.is_file() {
                    return Self::separate_dwarf(&path, &image, bytes).map(Some);
                }
            }
        }
        Ok(None)
    }

    fn pdb(path: &Path, image: &object::File<'_>, codeview: object::CodeView<'_>) -> Result<Self> {
        let functions = ms_pdb::read(
            path,
            image.architecture(),
            image.relative_address_base(),
            codeview,
        )
        .with_context(|| format!("could not load PDB {}", path.display()))?;
        Ok(Self {
            format: DebugFormat::Pdb,
            path: path.to_owned(),
            functions,
        })
    }

    fn separate_dwarf(path: &Path, image: &object::File<'_>, image_bytes: &[u8]) -> Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
        let (slice, _) = native_slice(&bytes, Some(image.architecture()))?;
        let file = object::File::parse(slice)?;
        ensure!(
            file.architecture() == image.architecture() && file.format() == image.format(),
            "debug file format or architecture differs from the executable"
        );
        let matches = if bytes == image_bytes {
            true
        } else if image.format() == BinaryFormat::MachO {
            image
                .mach_uuid()?
                .is_some_and(|uuid| file.mach_uuid().ok().flatten() == Some(uuid))
        } else if let Some((_, crc)) = image.gnu_debuglink()? {
            crc32fast::hash(&bytes) == crc
        } else if let Some(id) = image.build_id()? {
            file.build_id()? == Some(id)
        } else {
            false
        };
        ensure!(matches, "DWARF file does not match the executable");
        let Some(functions) = dwarf::read(&file)? else {
            bail!("file has no DWARF debug information")
        };
        Ok(Self {
            format: DebugFormat::Dwarf,
            path: path.to_owned(),
            functions,
        })
    }

    pub fn apply(&self, image: &mut Image<'_>) {
        image.add_debug_functions(
            self.functions
                .iter()
                .map(|(&address, entry)| (address, entry.function.name.as_str())),
        );
    }

    pub fn function(&self, address: u64) -> Option<&DebugFunction> {
        self.functions.get(&address).map(|entry| &entry.function)
    }

    pub(crate) fn has_default_calling_convention(&self, address: u64) -> bool {
        self.functions
            .get(&address)
            .is_some_and(|entry| entry.default_calling_convention)
    }

    pub fn address(&self, name: &str) -> Result<Option<u64>> {
        let mut matches = self
            .functions
            .iter()
            .filter(|(_, entry)| entry.function.name == name);
        let Some((&address, _)) = matches.next() else {
            return Ok(None);
        };
        ensure!(
            matches.next().is_none(),
            "ambiguous debug symbol {name:?}; use its address"
        );
        Ok(Some(address))
    }
}

fn safe_basename(bytes: &[u8]) -> Option<String> {
    let path = String::from_utf8_lossy(bytes);
    let name = path.rsplit(['/', '\\']).next()?;
    if name.is_empty() || name == "." || name == ".." || name.contains([':', '\0']) {
        return None;
    }
    Some(name.to_owned())
}

fn dsym_file(bundle: &Path, image: &Path) -> Option<PathBuf> {
    Some(
        bundle
            .join("Contents")
            .join("Resources")
            .join("DWARF")
            .join(image.file_name()?),
    )
}

#[derive(Debug)]
pub struct DebugFunction {
    pub name: String,
    pub return_type: Option<DebugType>,
    pub parameters: Vec<DebugVariable>,
    pub locals: Vec<DebugVariable>,
    pub variadic: bool,
    pub parameters_known: bool,
}

#[derive(Debug)]
pub struct DebugVariable {
    pub name: String,
    pub value_type: Option<DebugType>,
    pub(crate) locations: Vec<DebugLocation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Storage {
    Register(Register),
    Relative(Register, i64),
    Cfa(i64),
}

#[derive(Debug)]
pub(crate) struct DebugLocation {
    pub storage: Storage,
    pub range: Range<u64>,
}

#[derive(Clone, Debug)]
pub struct DebugType {
    declarator: String,
    pub(crate) representation: Option<ValueType>,
    pub(crate) size: Option<u64>,
    pub(crate) pointee_size: Option<u64>,
    pub(crate) scalar_pointee: Option<ScalarPointee>,
    record_layout: Option<std::sync::Arc<RecordLayout>>,
    pointee_const: bool,
    pointee_volatile: bool,
    pub(crate) is_void: bool,
    pub(crate) float_bits: Option<u8>,
    pub(crate) neon_vector: bool,
    is_bool: bool,
    is_const: bool,
    is_volatile: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScalarKind {
    Integer { signed: bool },
    Float,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ScalarPointee {
    pub(crate) kind: ScalarKind,
    pub(crate) bits: u8,
    pub(crate) read_only: bool,
}

impl DebugType {
    pub(crate) fn neon_vector() -> Self {
        let mut ty = Self::named("__neon_vec128", None, Some(16));
        ty.neon_vector = true;
        ty
    }

    pub fn declaration(&self, name: &str) -> String {
        self.declarator.replace('$', name).trim().to_owned()
    }

    pub fn name(&self) -> String {
        self.declaration("")
    }

    pub(crate) fn floating(bits: u8) -> Self {
        let name = match bits {
            16 => "_Float16",
            32 => "float",
            64 => "double",
            _ => unreachable!("unsupported scalar floating-point width"),
        };
        let mut ty = Self::named(name, None, Some(u64::from(bits / 8)));
        ty.float_bits = Some(bits);
        ty
    }

    fn named(name: &str, representation: Option<ValueType>, size: Option<u64>) -> Self {
        let name = name.replace(['$', '\r', '\n'], "_");
        Self {
            declarator: format!("{name} $"),
            representation,
            size,
            pointee_size: None,
            scalar_pointee: None,
            record_layout: None,
            pointee_const: false,
            pointee_volatile: false,
            is_void: name == "void",
            float_bits: None,
            neon_vector: false,
            is_bool: false,
            is_const: false,
            is_volatile: false,
        }
    }

    fn scalar_storage(&self) -> Option<ScalarPointee> {
        if self.is_bool || self.is_void {
            return None;
        }
        let (kind, bits) = match self.representation {
            Some(ValueType::Signed(bits)) => (ScalarKind::Integer { signed: true }, bits),
            Some(ValueType::Unsigned(bits)) => (ScalarKind::Integer { signed: false }, bits),
            _ => (ScalarKind::Float, u32::from(self.float_bits?)),
        };
        (u64::from(bits) == self.size?.checked_mul(8)?).then_some(ScalarPointee {
            kind,
            bits: u8::try_from(bits).ok()?,
            read_only: self.is_const,
        })
    }

    pub(crate) fn pointed_record(&self, store: bool) -> Option<&RecordLayout> {
        if self.representation != Some(ValueType::Pointer) || (store && self.pointee_const) {
            return None;
        }
        self.record_layout.as_deref()
    }

    pub(crate) fn nonvolatile_record(&self, store: bool) -> Option<&RecordLayout> {
        (!self.pointee_volatile)
            .then(|| self.pointed_record(store))
            .flatten()
    }

    fn pointer(mut self, size: u64, operator: &str) -> Self {
        self.scalar_pointee = (operator == "*").then(|| self.scalar_storage()).flatten();
        if operator != "*" || self.representation.is_some() {
            self.record_layout = None;
        }
        self.pointee_const = self.is_const;
        self.pointee_volatile = self.is_volatile;
        self.pointee_size = if operator == "*" && !self.is_void {
            self.size
        } else {
            None
        };
        let pointer = if self
            .declarator
            .split_once('$')
            .is_some_and(|(_, suffix)| suffix.starts_with(['[', '(']))
        {
            format!("({operator}$)")
        } else {
            format!("{operator}$")
        };
        self.declarator = self.declarator.replace('$', &pointer);
        self.representation = Some(ValueType::Pointer);
        self.size = Some(size);
        self.is_void = false;
        self.float_bits = None;
        self.neon_vector = false;
        self.is_bool = false;
        self.is_const = false;
        self.is_volatile = false;
        self
    }

    fn array(mut self, count: Option<u64>) -> Self {
        self.declarator = self.declarator.replace(
            '$',
            &format!("$[{}]", count.map(|n| n.to_string()).unwrap_or_default()),
        );
        self.representation = None;
        self.pointee_size = None;
        self.scalar_pointee = None;
        self.record_layout = None;
        self.pointee_const = false;
        self.pointee_volatile = false;
        self.float_bits = None;
        self.neon_vector = false;
        self.size = self
            .size
            .zip(count)
            .and_then(|(size, count)| size.checked_mul(count));
        self
    }

    fn qualified(mut self, qualifier: &str) -> Self {
        self.is_const |= qualifier == "const";
        self.is_volatile |= qualifier == "volatile";
        if self.declarator.contains("*$") {
            self.declarator = self.declarator.replace("*$", &format!("* {qualifier} $"));
        } else {
            self.declarator = format!("{qualifier} {}", self.declarator);
        }
        self
    }
}

fn integer(size: u64, signed: bool) -> Option<ValueType> {
    let bits = size.checked_mul(8)?;
    matches!(bits, 8 | 16 | 32 | 64).then_some(if signed {
        ValueType::Signed(bits as u32)
    } else {
        ValueType::Unsigned(bits as u32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::{Options, analyze},
        decompile::{Abi, Arm64CallLocation, decompile_with_debug, lift_ir},
        image::Mode,
    };

    #[test]
    fn aarch64_renders_typed_scalar_memory_when_the_pointer_origin_is_known() {
        let u64_type = || DebugType::named("uint64_t", integer(8, false), Some(8));
        let parameters = [
            ("dst", u64_type().pointer(8, "*")),
            ("src", u64_type().qualified("const").pointer(8, "*")),
            ("slot", DebugType::named("int", integer(4, true), Some(4))),
            ("value", u64_type()),
            ("fout", DebugType::floating(64).pointer(8, "*")),
            (
                "fin",
                DebugType::floating(64).qualified("const").pointer(8, "*"),
            ),
        ];
        let debug = DebugSymbols {
            format: DebugFormat::Dwarf,
            path: "typed.elf".into(),
            functions: BTreeMap::from([(
                0x1000,
                DebugEntry {
                    function: DebugFunction {
                        name: "access".into(),
                        return_type: Some(DebugType::named("void", None, None)),
                        parameters: parameters
                            .into_iter()
                            .map(|(name, ty)| DebugVariable {
                                name: name.into(),
                                value_type: Some(ty),
                                locations: Vec::new(),
                            })
                            .collect(),
                        locals: Vec::new(),
                        variadic: false,
                        parameters_known: true,
                    },
                    default_calling_convention: true,
                },
            )]),
        };
        let render = |words: &[u32]| {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(&image, &[], Options::default()).unwrap();
            decompile_with_debug(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&debug))
                .unwrap()
                .to_string()
        };
        let fixed = render(&[
            0xaa00_03e8, // mov x8, x0
            0xa941_2829, // ldp x9, x10, [x1, #16]
            0xa900_a909, // stp x9, x10, [x8, #8]
            0xd65f_03c0, // ret
        ]);
        assert!(
            fixed.contains("x9 = src[2];") && fixed.contains("x10 = src[3];"),
            "{fixed}"
        );
        assert!(
            fixed.contains("dst[1] = x9;") && fixed.contains("dst[2] = x10;"),
            "{fixed}"
        );
        assert!(
            !fixed.contains("x8") && !fixed.contains("uintptr_t"),
            "{fixed}"
        );

        let indexed = render(&[
            0xf822_d803, // str x3, [x0, w2, sxtw #3]
            0xfc62_d8a0, // ldr d0, [x5, w2, sxtw #3]
            0xfd00_0480, // str d0, [x4, #8]
            0xd65f_03c0, // ret
        ]);
        assert!(indexed.contains("dst[slot] = value;"), "{indexed}");
        assert!(
            indexed.contains("d0 = fin[slot];") && indexed.contains("fout[1] = d0;"),
            "{indexed}"
        );

        let fallback = render(&[
            0x3940_0429, // ldrb w9, [x1, #1]
            0xf840_082a, // ldtr x10, [x1]
            0xf900_0023, // str x3, [x1] (declared pointer to const)
            0xd65f_03c0, // ret
        ]);
        assert!(
            fallback.contains("__read8(") && fallback.contains("__read_unprivileged64("),
            "{fallback}"
        );
        assert!(
            fallback.contains("__write64(") && !fallback.contains("src["),
            "{fallback}"
        );

        let mut branch = [
            0x9100_4008, // add x8, x0, #16
            0x3400_0042, // cbz w2, join
            0x9100_6008, // add x8, x0, #24
            0xf900_0103, // join: str x3, [x8]
            0xd65f_03c0, // ret
        ];
        let disagree = render(&branch);
        assert!(
            disagree.contains("__write64(x8, value);") && !disagree.contains("dst["),
            "{disagree}"
        );
        branch[2] = branch[0];
        let agree = render(&branch);
        assert!(
            agree.contains("dst[2] = value;") && !agree.contains("x8"),
            "{agree}"
        );
    }

    #[test]
    fn aarch64_scaled_countdowns_recover_typed_streams_on_unchanged_entry_paths() {
        let parameters = [
            (
                "dst",
                DebugType::named("uint64_t", integer(8, false), Some(8)).pointer(8, "*"),
            ),
            (
                "src",
                DebugType::named("uint32_t", integer(4, false), Some(4))
                    .qualified("const")
                    .pointer(8, "*"),
            ),
            (
                "count",
                DebugType::named("size_t", integer(8, false), Some(8)),
            ),
            (
                "offset_destination",
                DebugType::named("uint64_t", integer(8, false), Some(8)),
            ),
        ];
        let debug = DebugSymbols {
            format: DebugFormat::Dwarf,
            path: "scale.elf".into(),
            functions: BTreeMap::from([(
                0x1000,
                DebugEntry {
                    function: DebugFunction {
                        name: "convert".into(),
                        return_type: Some(DebugType::named("void", None, None)),
                        parameters: parameters
                            .into_iter()
                            .map(|(name, ty)| DebugVariable {
                                name: name.into(),
                                value_type: Some(ty),
                                locations: Vec::new(),
                            })
                            .collect(),
                        locals: Vec::new(),
                        variadic: false,
                        parameters_known: true,
                    },
                    default_calling_convention: true,
                },
            )]),
        };
        let render = |words: &[u32]| {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(&image, &[], Options::default()).unwrap();
            decompile_with_debug(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&debug))
                .unwrap()
                .to_string()
        };
        let iteration = [
            0xd37e_f448, // lsl x8, x2, #2
            0xb840_4429, // ldr w9, [x1], #4
            0xf100_1108, // subs x8, x8, #4
            0xf800_8409, // str x9, [x0], #8
            0x54ff_ffa1, // b.ne ldr
            0xd65f_03c0, // ret
        ];
        let guarded: Vec<_> = [0xb400_00c2].into_iter().chain(iteration).collect(); // cbz x2, ret
        let code = render(&guarded);
        assert!(
            code.contains("end = ((count << 2) - 1ULL) / 4 + 1; i < end; i += 1"),
            "{code}"
        );
        assert!(
            code.contains("__read32((uintptr_t)&src[i])")
                && code.contains("__write64((uintptr_t)&dst[i],"),
            "{code}"
        );

        let rebased: Vec<_> = [
            0xb400_0102, // cbz x2, ret
            0xb400_0043, // cbz x3, setup
            0x9100_2000, // add x0, x0, #8
        ]
        .into_iter()
        .chain(iteration)
        .collect();
        let code = render(&rebased);
        assert!(
            code.contains("__read32((uintptr_t)&src[i])") && code.contains("__write64(x0 + i * 8,"),
            "{code}"
        );
        assert!(
            code.contains("x0 = x0 + 8;") && !code.contains("&dst[i]"),
            "{code}"
        );
    }

    #[test]
    fn aarch64_pointer_end_uses_elements_only_for_matching_address_residues() {
        let u32 = DebugType::named("uint32_t", integer(4, false), Some(4));
        let parameters = [
            ("src", u32.clone().qualified("const").pointer(8, "*")),
            ("dst", u32.pointer(8, "*")),
            (
                "count",
                DebugType::named("size_t", integer(8, false), Some(8)),
            ),
        ];
        let debug = DebugSymbols {
            format: DebugFormat::Dwarf,
            path: "copy.elf".into(),
            functions: BTreeMap::from([(
                0x1000,
                DebugEntry {
                    function: DebugFunction {
                        name: "copy_to_end".into(),
                        return_type: Some(DebugType::named("void", None, None)),
                        parameters: parameters
                            .into_iter()
                            .map(|(name, ty)| DebugVariable {
                                name: name.into(),
                                value_type: Some(ty),
                                locations: Vec::new(),
                            })
                            .collect(),
                        locals: Vec::new(),
                        variadic: false,
                        parameters_known: true,
                    },
                    default_calling_convention: true,
                },
            )]),
        };
        let mut instructions = [
            0x8b02_080au32, // add x10, x0, x2, lsl #2
            0x9100_014a,    // add x10, x10, #0
            0x1400_0001,    // b mov
            0xaa00_03e9,    // mov x9, x0
            0xeb0a_013f,    // cmp x9, x10
            0x5400_00e0,    // b.eq ret
            0xb840_452c,    // ldr w12, [x9], #4
            0x3400_004c,    // cbz w12, str
            0x1100_098c,    // add w12, w12, #2
            0xb800_442c,    // str w12, [x1], #4
            0xeb0a_013f,    // cmp x9, x10
            0x54ff_ff61,    // b.ne ldr
            0xd65f_03c0,    // ret
        ];
        let render = |words: &[u32]| {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(&image, &[], Options::default()).unwrap();
            decompile_with_debug(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&debug))
                .unwrap()
                .to_string()
        };

        let code = render(&instructions);
        assert!(
            code.contains("end = (x10 - ((uintptr_t)src)) / 4; i != end; i += 1"),
            "{code}"
        );
        assert!(code.contains("__read32((uintptr_t)&src[i])"), "{code}");
        assert!(
            code.contains("__write32((uintptr_t)&dst[i], w12)"),
            "{code}"
        );
        assert!(
            code.contains("x9 = (uintptr_t)src;") && code.contains("if (x9 != x10)"),
            "{code}"
        );

        instructions[1] = 0x9100_054a; // add x10, x10, #1
        let code = render(&instructions);
        assert!(
            code.contains("end_bytes = x10 - ((uintptr_t)src); i * 4 != end_bytes; i += 1"),
            "{code}"
        );

        let inclusive = [
            0x8b02_080a, // add x10, x0, x2, lsl #2
            0xaa00_03e9, // mov x9, x0
            0xeb0a_013f, // cmp x9, x10
            0x5400_00c0, // b.eq ret
            0xb940_012c, // ldr w12, [x9]
            0xeb0a_013f, // cmp x9, x10
            0x9100_1129, // add x9, x9, #4
            0xb800_442c, // str w12, [x1], #4
            0x54ff_ff81, // b.ne ldr
            0xd65f_03c0, // ret
        ];
        let code = render(&inclusive);
        assert!(
            code.contains("end = (x10 - ((uintptr_t)src)) / 4; i <= end; i += 1"),
            "{code}"
        );
        assert!(
            code.contains("__read32((uintptr_t)&src[i])") && !code.contains("if (i == end)"),
            "{code}"
        );
    }

    #[test]
    fn aarch64_uses_debug_element_width_for_vector_loop_indices() {
        let u16 = DebugType::named("uint16_t", integer(2, false), Some(2));
        let byte_count = DebugType::named("size_t", integer(8, false), Some(8));
        let parameters = [
            ("dst", u16.clone().pointer(8, "*")),
            ("src", u16.qualified("const").pointer(8, "*")),
            ("n", byte_count),
        ];
        let debug = DebugSymbols {
            format: DebugFormat::Dwarf,
            path: "copy.elf".into(),
            functions: BTreeMap::from([(
                0x1000,
                DebugEntry {
                    function: DebugFunction {
                        name: "copy_rows".into(),
                        return_type: Some(DebugType::named("void", None, None)),
                        parameters: parameters
                            .into_iter()
                            .map(|(name, ty)| DebugVariable {
                                name: name.into(),
                                value_type: Some(ty),
                                locations: Vec::new(),
                            })
                            .collect(),
                        locals: Vec::new(),
                        variadic: false,
                        parameters_known: true,
                    },
                    default_calling_convention: true,
                },
            )]),
        };
        let instructions = [
            0xb400_0102u32, // cbz x2, ret
            0xaa02_03e8,    // mov x8, x2
            0xaa00_03e9,    // mov x9, x0
            0xaa01_03ea,    // mov x10, x1
            0x3cc1_0540,    // ldr q0, [x10], #16
            0xf100_2108,    // subs x8, x8, #8
            0x3c81_0520,    // str q0, [x9], #16
            0x54ff_ffa1,    // b.ne ldr
            0xd65f_03c0,    // ret
        ];
        let bytes: Vec<_> = instructions
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let code = decompile_with_debug(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&debug))
            .unwrap()
            .to_string();
        assert!(code.contains("end = n; i != end; i += 8"), "{code}");
        assert!(
            code.contains("__neon_load128((uintptr_t)&src[i])"),
            "{code}"
        );
        assert!(
            code.contains("__neon_store128((uintptr_t)&dst[i], v0)"),
            "{code}"
        );

        let mut debug = debug;
        debug
            .functions
            .get_mut(&0x1000)
            .unwrap()
            .function
            .parameters
            .push(DebugVariable {
                name: "start".into(),
                value_type: Some(DebugType::named("size_t", integer(8, false), Some(8))),
                locations: Vec::new(),
            });
        let instructions = [
            0xb400_01a2u32, // cbz x2, ret
            0xaa02_03e8,    // mov x8, x2
            0x8b03_0409,    // add x9, x0, x3, lsl #1
            0x9100_4129,    // add x9, x9, #16
            0x8b03_042a,    // add x10, x1, x3, lsl #1
            0xaa1f_03e3,    // mov x3, xzr
            0x3cc1_0540,    // ldr q0, [x10], #16
            0xf100_2108,    // subs x8, x8, #8
            0x9100_612c,    // add x12, x9, #24
            0xd100_218d,    // sub x13, x12, #8
            0x9100_8129,    // add x9, x9, #32
            0xad3f_81a0,    // stp q0, q0, [x13, #-16]
            0x54ff_ff41,    // b.ne ldr
            0xd65f_03c0,    // ret
        ];
        let bytes: Vec<_> = instructions
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let code =
            decompile_with_debug(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&debug)).unwrap();
        let text = code.to_string();
        assert!(
            text.contains("x9 = (int64_t)(x3 << 1) / 2;") && text.contains("x3 = 0;"),
            "{text}"
        );
        assert!(
            text.contains("__neon_load128((uintptr_t)&src[(int64_t)(x10 + i)])"),
            "{text}"
        );
        assert!(
            text.contains("__neon_store128((uintptr_t)&dst[(int64_t)(x9 + i * 2 + 8)], v0)"),
            "{text}"
        );
        assert!(
            text.contains("__neon_store128((uintptr_t)&dst[(int64_t)(x9 + i * 2 + 16)], v0)"),
            "{text}"
        );
        assert!(!text.contains("x12 =") && !text.contains("x13 ="), "{text}");
        assert_eq!(code.source_aliases[&0x1020], 0x1018);
    }

    #[test]
    fn aarch64_typed_calls_follow_float_registers_and_platform_stack_slots() {
        use crate::decompile::Arm64FloatWidth;

        let mut types = vec![DebugType::floating(32); 8];
        types.push(DebugType::named("unsigned int", integer(4, false), Some(4)));
        types.extend([DebugType::floating(32), DebugType::floating(32)]);
        let debug = DebugSymbols {
            format: DebugFormat::Dwarf,
            path: "fixture.elf".into(),
            functions: BTreeMap::from([(
                0x1030,
                DebugEntry {
                    function: DebugFunction {
                        name: "blend_many".into(),
                        return_type: Some(DebugType::floating(64)),
                        parameters: types
                            .into_iter()
                            .enumerate()
                            .map(|(index, ty)| DebugVariable {
                                name: format!("p{index}"),
                                value_type: Some(ty),
                                locations: Vec::new(),
                            })
                            .collect(),
                        locals: Vec::new(),
                        variadic: false,
                        parameters_known: true,
                    },
                    default_calling_convention: true,
                },
            )]),
        };
        for (abi, second_offset) in [(Abi::Aapcs64, 8), (Abi::DarwinArm64, 4)] {
            let words = [
                0xd100_83ff_u32, // sub sp, sp, #32
                0xf900_0bfe,     // str x30, [sp, #16]
                0x1e2f_1010,     // fmov s16, #1.5
                0xbd00_03f0,     // str s16, [sp]
                0x1e20_9011,     // fmov s17, #2.5
                0xbd00_03f1 | ((second_offset as u32 / 4) << 10),
                0x9400_0006, // bl blend_many
                0x1e60_2800, // fadd d0, d0, d0
                0xf940_0bfe, // ldr x30, [sp, #16]
                0x9100_83ff, // add sp, sp, #32
                0xd65f_03c0, // ret
                0xd503_201f, // alignment
                0xd65f_03c0, // blend_many: ret
                0x17ff_ffff, // tail entry: b blend_many
                0x3500_0041, // joined entry: cbnz w1, join
                0x1e2f_1000, // fmov s0, #1.5
                0x17ff_fffc, // join: b blend_many
            ];
            let bytes: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(&image, &[0x1030, 0x1034, 0x1038], Options::default()).unwrap();
            let lift = |entry| lift_ir(&report, Mode::Arm64, entry, abi, Some(&debug)).unwrap();
            let render = |entry| {
                decompile_with_debug(&report, Mode::Arm64, entry, abi, Some(&debug))
                    .unwrap()
                    .to_string()
            };

            let ir = lift(0x1000);
            let call = ir.blocks[0]
                .operations
                .iter()
                .find_map(|op| op.arm64_call.as_ref())
                .unwrap();
            assert_eq!(
                call.arguments[7].location,
                Arm64CallLocation::FloatRegister { index: 7 }
            );
            assert_eq!(
                call.arguments[8].location,
                Arm64CallLocation::Register { index: 0 }
            );
            assert_eq!(
                call.arguments[9].constant,
                Some(u64::from(1.5_f32.to_bits()))
            );
            assert_eq!(
                call.arguments[10].constant,
                Some(u64::from(2.5_f32.to_bits()))
            );
            assert_eq!(
                call.arguments[10].location,
                Arm64CallLocation::Stack {
                    offset: second_offset
                }
            );
            assert_eq!(
                call.result.as_ref().unwrap().float_width,
                Some(Arm64FloatWidth::F64)
            );
            let c = render(0x1000);
            assert!(c.contains("blend_many(fp_arg_0, fp_arg_1, fp_arg_2, fp_arg_3, fp_arg_4, fp_arg_5, fp_arg_6, fp_arg_7, arg_0, 1.5f, 2.5f)"), "{c}");
            assert!(c.contains("return d0 + d0;"), "{c}");
            assert!(
                !c.contains("__arm64_read_") && !c.contains("__store") && !c.contains("__load"),
                "{c}"
            );

            let tail = render(0x1034);
            assert!(
                tail.contains(&format!(
                    "arg_stack_0_f32, arg_stack_{second_offset:x}_f32);"
                )),
                "{tail}"
            );
            let joined = lift(0x1038);
            let call = joined
                .blocks
                .iter()
                .find_map(|block| block.terminator.arm64_call.as_ref())
                .unwrap();
            assert!(!call.arguments[0].incoming_register && call.arguments[0].constant.is_none());
            assert!(call.arguments[1].incoming_register);
        }
    }

    #[test]
    fn aarch64_typed_calls_recover_platform_stack_layout_and_tail_transfers() {
        let ty = DebugType::named("unsigned int", integer(4, false), Some(4));
        let mut debug = DebugSymbols {
            format: DebugFormat::Dwarf,
            path: "fixture.elf".into(),
            functions: BTreeMap::from([(
                0x1030,
                DebugEntry {
                    function: DebugFunction {
                        name: "fold10".into(),
                        return_type: Some(ty.clone()),
                        parameters: (0..10)
                            .map(|index| DebugVariable {
                                name: format!("p{index}"),
                                value_type: Some(ty.clone()),
                                locations: Vec::new(),
                            })
                            .collect(),
                        locals: Vec::new(),
                        variadic: false,
                        parameters_known: true,
                    },
                    default_calling_convention: true,
                },
            )]),
        };
        for (abi, second_offset) in [(Abi::Aapcs64, 8), (Abi::DarwinArm64, 4)] {
            let mut words = [
                0xd100_83ff_u32,                                  // sub sp, sp, #32
                0xa901_7bfd,                                      // stp x29, x30, [sp, #16]
                0x5280_0528,                                      // mov w8, #41
                0xb900_03e8,                                      // str w8, [sp]
                0x5280_0728,                                      // mov w8, #57
                0xb900_03e8 | ((second_offset as u32 / 4) << 10), // str w8, [sp, #4 or #8]
                0x9400_0006,                                      // bl fold10
                0xa941_7bfd,                                      // ldp x29, x30, [sp, #16]
                0x9100_83ff,                                      // add sp, sp, #32
                0xd65f_03c0,                                      // ret
                0xd503_201f,                                      // alignment
                0xd503_201f,                                      // alignment
                0x1100_0400,                                      // fold10: add w0, w0, #1
                0xd65f_03c0,                                      // ret
                0x5280_0261,                                      // tail entry: mov w1, #19
                0x17ff_fffd,                                      // b fold10
                0xd100_43ff, // unbalanced entry: sub sp, sp, #16
                0x17ff_fffb, // b fold10
                0x3500_0042, // joined entry: cbnz w2, join
                0x5280_00e0, // mov w0, #7
                0x17ff_fff8, // join: b fold10
                0x97ff_fff7, // lost LR entry: bl fold10
                0x17ff_fff6, // b fold10 without restoring LR
            ];
            if abi == Abi::DarwinArm64 {
                // Clang packs the two 32-bit stack arguments into one store on macOS.
                words[2..6].copy_from_slice(&[0xd280_0528, 0xf2c0_0728, 0xf900_03e8, 0xd503_201f]);
            }
            let bytes: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(
                &image,
                &[0x1030, 0x1038, 0x1040, 0x1048, 0x1054],
                Options::default(),
            )
            .unwrap();
            let lift = |entry| lift_ir(&report, Mode::Arm64, entry, abi, Some(&debug)).unwrap();
            let render = |entry| {
                decompile_with_debug(&report, Mode::Arm64, entry, abi, Some(&debug))
                    .unwrap()
                    .to_string()
            };
            let ir = lift(0x1000);
            let call = ir
                .blocks
                .iter()
                .flat_map(|block| &block.operations)
                .find_map(|op| op.arm64_call.as_ref())
                .unwrap();
            assert_eq!(call.name, "fold10");
            assert_eq!(call.arguments.len(), 10);
            assert!(call.arguments[0].incoming_register);
            assert_eq!(call.arguments[8].constant, Some(41));
            assert_eq!(call.arguments[9].constant, Some(57));
            assert_eq!(
                call.arguments[9].location,
                Arm64CallLocation::Stack {
                    offset: second_offset
                }
            );
            assert_eq!(
                ir.blocks
                    .last()
                    .unwrap()
                    .terminator
                    .arm64_result
                    .unwrap()
                    .width,
                32
            );
            let text = render(0x1000);
            assert!(
                text.contains(
                    "fold10(arg_0, arg_1, arg_2, arg_3, arg_4, arg_5, arg_6, arg_7, 0x29, 0x39)"
                ),
                "{text}"
            );
            assert!(!text.contains("__arm64_read_registers"), "{text}");
            for frame_effect in [
                "__arm64_entry_sp",
                "__store_pair",
                "__load_pair",
                "__write",
                "w8 =",
            ] {
                assert!(!text.contains(frame_effect), "{text}");
            }
            assert!(render(0x1038).contains(&format!("return fold10(arg_0, 19, arg_2, arg_3, arg_4, arg_5, arg_6, arg_7, arg_stack_0_32, arg_stack_{second_offset:x}_32);")));
            assert!(lift(0x1040).blocks[0].terminator.arm64_call.is_none());
            assert!(
                lift(0x1054)
                    .blocks
                    .last()
                    .unwrap()
                    .terminator
                    .arm64_call
                    .is_none()
            );
            let ir = lift(0x1048);
            let joined = ir
                .blocks
                .last()
                .unwrap()
                .terminator
                .arm64_call
                .as_ref()
                .unwrap();
            assert!(
                !joined.arguments[0].incoming_register && joined.arguments[0].constant.is_none()
            );
            assert!(render(0x1048).contains("return fold10(result, arg_1"));

            // A reload from the outgoing area after a call must retain machine
            // memory even though the same function restores its frame record.
            words[7..11].copy_from_slice(&[0xb940_03e9, 0xa941_7bfd, 0x9100_83ff, 0xd65f_03c0]);
            let bytes: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
            let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
            let report = analyze(&image, &[0x1030], Options::default()).unwrap();
            let text = decompile_with_debug(&report, Mode::Arm64, 0x1000, abi, Some(&debug))
                .unwrap()
                .to_string();
            assert!(
                text.contains("__read32(sp)") && text.contains("__arm64_entry_sp()"),
                "{text}"
            );
        }
        debug.functions.get_mut(&0x1030).unwrap().function.variadic = true;
        let bytes: Vec<_> = [0x9400_000c_u32, 0xd65f_03c0]
            .into_iter()
            .chain([0xd503_201f; 10])
            .chain([0xd65f_03c0])
            .flat_map(u32::to_le_bytes)
            .collect();
        let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let ir = lift_ir(&report, Mode::Arm64, 0x1000, Abi::Aapcs64, Some(&debug)).unwrap();
        assert!(
            ir.blocks
                .iter()
                .flat_map(|block| &block.operations)
                .all(|operation| operation.arm64_call.is_none())
        );
    }

    #[test]
    fn a_fixed_debug_signature_recovers_direct_call_arguments() {
        let bytes = [
            0x48, 0x83, 0xec, 0x28, // sub rsp, 40
            0xe8, 5, 0, 0, 0, // call combine
            0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 40; ret
            0x89, 0xc8, 0x01, 0xd0, 0xc3, // combine: mov eax, ecx; add eax, edx; ret
        ];
        let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let integer_type = DebugType::named("int", integer(4, true), Some(4));
        let unsigned_type = DebugType::named("unsigned int", integer(4, false), Some(4));
        let callee = DebugFunction {
            name: "combine".into(),
            return_type: Some(integer_type.clone()),
            parameters: vec![
                DebugVariable {
                    name: "left".into(),
                    value_type: Some(integer_type),
                    locations: Vec::new(),
                },
                DebugVariable {
                    name: "right".into(),
                    value_type: Some(unsigned_type),
                    locations: Vec::new(),
                },
            ],
            locals: Vec::new(),
            variadic: false,
            parameters_known: true,
        };
        let mut debug = DebugSymbols {
            format: DebugFormat::Pdb,
            path: "fixture.pdb".into(),
            functions: BTreeMap::from([(
                0x100e,
                DebugEntry {
                    function: callee,
                    default_calling_convention: true,
                },
            )]),
        };
        let render = |debug: &DebugSymbols| {
            decompile_with_debug(&report, Mode::X64, 0x1000, Abi::WindowsX64, Some(debug)).unwrap()
        };
        let result = render(&debug);
        let text = result.to_string();
        assert!(
            text.starts_with("int32_t entry(int32_t arg1, uint32_t arg2)"),
            "{text}"
        );
        assert!(text.contains("combine(arg1, arg2)"), "{text}");
        assert!(!text.contains("__call"), "{text}");

        debug
            .functions
            .get_mut(&0x100e)
            .unwrap()
            .default_calling_convention = false;
        let opaque = render(&debug).to_string();
        assert!(opaque.contains("__call(combine);"), "{opaque}");
    }

    #[test]
    fn source_names_replace_abi_arguments_and_matching_stack_slots() {
        let bytes = [
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc,
            0x83, 0xc0, 0x05, 0xc9, 0xc3,
        ];
        let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        let ty = DebugType::named("int", integer(4, true), Some(4));
        let fixture = DebugFunction {
            name: "example".to_owned(),
            return_type: Some(ty.clone()),
            parameters_known: true,
            parameters: vec![DebugVariable {
                name: "count".to_owned(),
                value_type: Some(ty.clone()),
                locations: Vec::new(),
            }],
            locals: vec![DebugVariable {
                name: "candidate".to_owned(),
                value_type: Some(ty),
                locations: vec![DebugLocation {
                    storage: Storage::Relative(Register::RBP, -4),
                    range: 0x1004..0x1012,
                }],
            }],
            variadic: false,
        };
        let debug = DebugSymbols {
            format: DebugFormat::Pdb,
            path: PathBuf::from("fixture.pdb"),
            functions: BTreeMap::from([(
                0x1000,
                DebugEntry {
                    function: fixture,
                    default_calling_convention: true,
                },
            )]),
        };
        let result =
            decompile_with_debug(&report, Mode::X64, 0x1000, Abi::WindowsX64, Some(&debug))
                .unwrap();
        let rendered = result.to_string();
        assert!(rendered.starts_with("int example(int count)"), "{rendered}");
        assert!(rendered.contains("int candidate;"), "{rendered}");
        assert!(
            rendered.contains("candidate =") && !rendered.contains("local_c"),
            "{rendered}"
        );
        assert_eq!(result.debug_format, Some(DebugFormat::Pdb));
    }
}
