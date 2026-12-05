use super::{Abi, Pointee, ValueType, X86Mode, identifier};
use crate::{
    analysis::Analysis,
    debug::{DebugFunction, DebugSymbols, DebugType, Storage},
    decode::{Flow, x86_import_operand},
    image::Import,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type CallSites = BTreeMap<u64, Call>;

pub(super) struct Call {
    pub name: String,
    pub signature: Option<Signature>,
}

pub(super) struct Signature {
    pub params: Vec<Argument>,
    pub result: Option<ValueType>,
}

pub(super) struct Argument {
    pub ty: ValueType,
    pub spelling: String,
}

pub(super) fn resolve(
    report: &Analysis,
    mode: X86Mode,
    abi: Abi,
    blocks: &BTreeSet<u64>,
    symbols: Option<&DebugSymbols>,
) -> CallSites {
    if report.import_slots.is_empty() && symbols.is_none() {
        return CallSites::new();
    }
    blocks
        .iter()
        .flat_map(|address| report.block_instructions(&report.blocks[address]))
        .filter_map(|instruction| {
            let call = match instruction.flow {
                Flow::Call {
                    target: Some(address),
                } => {
                    if let Some((symbols, debug)) =
                        symbols.and_then(|symbols| Some((symbols, symbols.function(address)?)))
                    {
                        Call {
                            name: identifier(&debug.name, address),
                            signature: symbols
                                .has_default_calling_convention(address)
                                .then(|| debug_signature(debug, address, abi))
                                .flatten(),
                        }
                    } else {
                        imported_call(report, *report.import_thunks.get(&address)?, abi)?
                    }
                }
                Flow::Jump {
                    target: Some(address),
                } => imported_call(report, *report.import_thunks.get(&address)?, abi)?,
                Flow::Call { target: None } | Flow::Jump { target: None } => imported_call(
                    report,
                    x86_import_operand(instruction, mode.architecture())?,
                    abi,
                )?,
                _ => return None,
            };
            Some((instruction.address, call))
        })
        .collect()
}

fn imported_call(report: &Analysis, slot: u64, abi: Abi) -> Option<Call> {
    let import = report
        .import_slots
        .get(&slot)
        .filter(|import| import.function != Some(false))?;
    Some(Call {
        name: identifier(&import.name, slot),
        signature: crt_signature(import, abi),
    })
}

fn debug_signature(function: &DebugFunction, entry: u64, abi: Abi) -> Option<Signature> {
    let registers = abi.registers();
    if registers.is_empty()
        || !function.parameters_known
        || function.variadic
        || function.parameters.len() > registers.len()
    {
        return None;
    }
    let result = function.return_type.as_ref()?;
    let result = if result.is_void {
        None
    } else {
        Some(integer_class(result)?)
    };
    let params = function.parameters.iter().zip(registers).map(|(parameter, expected)| {
        // An explicitly different entry register is evidence of a nonstandard ABI.
        if parameter.locations.iter().any(|location| location.range.contains(&entry)
            && matches!(location.storage, Storage::Register(register) if register.full_register() != *expected))
        {
            return None;
        }
        let ty = parameter.value_type.as_ref()?;
        Some(Argument { ty: integer_class(ty)?, spelling: ty.name() })
    }).collect::<Option<_>>()?;
    Some(Signature { params, result })
}

fn integer_class(ty: &DebugType) -> Option<ValueType> {
    match ty.representation? {
        value @ (ValueType::Signed(8 | 16 | 32 | 64) | ValueType::Unsigned(8 | 16 | 32 | 64)) => {
            Some(value)
        }
        value if value.is_pointer() && ty.size == Some(8) => Some(value),
        _ => None,
    }
}

fn crt_signature(import: &Import, abi: Abi) -> Option<Signature> {
    let trusted = match abi {
        Abi::WindowsX64 => {
            let library = import.library.to_ascii_lowercase();
            matches!(
                library.as_str(),
                "msvcrt.dll" | "ucrtbase.dll" | "ucrtbased.dll"
            ) || library.starts_with("api-ms-win-crt-") && library.ends_with(".dll")
        }
        Abi::SystemV64 => is_glibc_import(import),
        _ => false,
    };
    if !trusted {
        return None;
    }
    libc_signature(&import.name, 64)
}

pub(super) fn is_glibc_import(import: &Import) -> bool {
    import.function == Some(true)
        && import.library == "libc.so.6"
        && import
            .version
            .as_deref()
            .is_some_and(|version| version.starts_with("GLIBC_"))
}

pub(super) fn libc_signature(name: &str, word: u32) -> Option<Signature> {
    use ValueType::{Pointer, Signed, TypedPointer, Unsigned};
    let size = (Unsigned(word), "size_t");
    const INT: (ValueType, &str) = (Signed(32), "int32_t");
    const PTR: (ValueType, &str) = (Pointer, "void *");
    const fn read_only(pointee: Pointee) -> ValueType {
        TypedPointer {
            pointee,
            read_only: true,
        }
    }
    const CONST_PTR: (ValueType, &str) = (read_only(Pointee::Void), "const void *");
    const STR: (ValueType, &str) = (read_only(Pointee::Char), "const char *");
    const WSTR: (ValueType, &str) = (read_only(Pointee::Wchar), "const wchar_t *");
    let (params, result): (&[(ValueType, &str)], Option<ValueType>) = match name {
        "strlen" => (&[STR], Some(size.0)),
        "strnlen" => (&[STR, size], Some(size.0)),
        "wcslen" => (&[WSTR], Some(size.0)),
        "wcsnlen" => (&[WSTR, size], Some(size.0)),
        "strcmp" => (&[STR, STR], Some(Signed(32))),
        "strncmp" => (&[STR, STR, size], Some(Signed(32))),
        "memcpy" | "memmove" => (&[PTR, CONST_PTR, size], Some(Pointer)),
        "memset" => (&[PTR, INT, size], Some(Pointer)),
        "memcmp" => (&[CONST_PTR, CONST_PTR, size], Some(Signed(32))),
        "malloc" => (&[size], Some(Pointer)),
        "calloc" => (&[size, size], Some(Pointer)),
        "realloc" => (&[PTR, size], Some(Pointer)),
        "free" => (&[PTR], None),
        _ => return None,
    };
    let params = params
        .iter()
        .map(|&(ty, spelling)| Argument {
            ty,
            spelling: spelling.to_owned(),
        })
        .collect();
    Some(Signature { params, result })
}
