mod dwarf;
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
    riscv_reduced_abi: bool,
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
                    riscv_reduced_abi: riscv_reduced_abi(&image),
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
            riscv_reduced_abi: false,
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
            riscv_reduced_abi: riscv_reduced_abi(image),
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

    pub(crate) fn has_standard_riscv_calling_convention(&self, address: u64) -> bool {
        !self.riscv_reduced_abi && self.has_default_calling_convention(address)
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

fn riscv_reduced_abi(image: &object::File<'_>) -> bool {
    image.architecture() == Architecture::Riscv32
        && matches!(image.flags(), object::FileFlags::Elf { e_flags, .. }
            if e_flags & object::elf::EF_RISCV_RVE != 0)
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
    pub(crate) is_void: bool,
}

impl DebugType {
    pub fn declaration(&self, name: &str) -> String {
        self.declarator.replace('$', name).trim().to_owned()
    }

    pub fn name(&self) -> String {
        self.declaration("")
    }

    fn named(name: &str, representation: Option<ValueType>, size: Option<u64>) -> Self {
        let name = name.replace(['$', '\r', '\n'], "_");
        Self {
            declarator: format!("{name} $"),
            representation,
            size,
            is_void: name == "void",
        }
    }

    fn pointer(mut self, size: u64, operator: &str) -> Self {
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
        self
    }

    fn array(mut self, count: Option<u64>) -> Self {
        self.declarator = self.declarator.replace(
            '$',
            &format!("$[{}]", count.map(|n| n.to_string()).unwrap_or_default()),
        );
        self.representation = None;
        self.size = self
            .size
            .zip(count)
            .and_then(|(size, count)| size.checked_mul(count));
        self
    }

    fn qualified(mut self, qualifier: &str) -> Self {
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
        decompile::{Abi, decompile_with_debug},
        image::Mode,
    };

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
            riscv_reduced_abi: false,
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
            riscv_reduced_abi: false,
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
