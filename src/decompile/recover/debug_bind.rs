use super::{Mode, Recovery, SiteFacts, ValueType, Variable};
use crate::debug::{DebugFunction, DebugVariable, Storage};
use crate::decode::x86::Register;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

type Binding = (bool, usize);
type StorageKey = (u32, i64);

struct LiveBinding {
    binding: Binding,
    range: Range<u64>,
    size: Option<u64>,
    scalar: bool,
}

impl Recovery {
    pub(in crate::decompile) fn apply_debug(
        &mut self,
        debug: &DebugFunction,
        mode: Mode,
        entry: u64,
    ) {
        let word = i64::from(mode.bitness() / 8);
        self.return_void = debug.return_type.as_ref().is_some_and(|ty| ty.is_void);
        let old_locals = self.locals.len();
        let mut names = BTreeSet::new();
        names.extend(self.locals.iter().map(|variable| variable.name.clone()));

        let mut mapping = BTreeMap::new();
        let old_parameters = std::mem::take(&mut self.params);
        let mut scalar_prefix = true;
        for (index, variable) in debug.parameters.iter().enumerate() {
            let representation = variable
                .value_type
                .as_ref()
                .and_then(|ty| ty.representation);
            let abi_index = self.parameters_slot(variable, index, scalar_prefix, entry);
            scalar_prefix &= representation.is_some()
                && variable
                    .value_type
                    .as_ref()
                    .and_then(|ty| ty.size)
                    .is_some_and(|size| size <= word as u64);
            let fallback = abi_index
                .and_then(|old| old_parameters.get(old))
                .map(|param| param.value_type);
            if let Some(abi_index) = abi_index {
                if fallback.is_none_or(|inferred| {
                    representation
                        .is_some_and(|source| width(source, mode) >= width(inferred, mode))
                }) {
                    mapping.insert(abi_index, index);
                }
            }
            self.params.push(source_variable(
                variable,
                &format!("arg{}", index + 1),
                fallback,
                mode,
                &mut names,
            ));
        }
        if debug.parameters.is_empty() && !debug.parameters_known {
            self.params = old_parameters;
            names.extend(self.params.iter().map(|parameter| parameter.name.clone()));
            mapping.extend((0..self.params.len()).map(|index| (index, index)));
        }
        for slot in &mut self.reg_params {
            *slot = slot.and_then(|previous| mapping.get(&previous).copied());
        }
        // Debug data can give a parameter location even when the ABI pass
        // could not infer a contiguous argument list.
        for (&previous, &new) in &mapping {
            if let Some(register) = self.reg_params.get_mut(previous) {
                register.get_or_insert(new);
            }
        }
        self.slots.retain(|_, (parameter, index)| {
            if !*parameter {
                return true;
            }
            if let Some(&new) = mapping.get(index) {
                *index = new;
                true
            } else {
                false
            }
        });
        for (index, variable) in debug.locals.iter().enumerate() {
            self.locals.push(source_variable(
                variable,
                &format!("debug_local{}", index + 1),
                None,
                mode,
                &mut names,
            ));
        }

        let mut locations = BTreeMap::<StorageKey, Vec<LiveBinding>>::new();
        for (parameter, start, variables) in [
            (true, 0, debug.parameters.as_slice()),
            (false, old_locals, debug.locals.as_slice()),
        ] {
            for (index, variable) in variables.iter().enumerate() {
                let ty = variable.value_type.as_ref();
                for location in &variable.locations {
                    let key = match location.storage {
                        Storage::Cfa(offset) => (0, offset),
                        Storage::Relative(reg, offset) => (reg.full_register() as u32, offset),
                        Storage::Register(_) => continue,
                    };
                    locations.entry(key).or_default().push(LiveBinding {
                        binding: (parameter, start + index),
                        range: location.range.clone(),
                        size: ty.and_then(|ty| ty.size),
                        scalar: ty.is_some_and(|ty| ty.representation.is_some()),
                    });
                }
            }
        }

        let mut early_home = BTreeMap::<i64, (Binding, u64)>::new();
        let mut shared = BTreeSet::new();
        for (&address, site) in &mut self.sites {
            let Some(offset) = site.stack else { continue };
            site.source_stack = match_binding(&locations, address, offset, word, site);
            if let Some(binding) = site.source_stack {
                match early_home.entry(offset) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((binding, address));
                    }
                    std::collections::btree_map::Entry::Occupied(entry)
                        if entry.get().0 != binding =>
                    {
                        shared.insert(offset);
                    }
                    _ => {}
                }
            }
        }
        if self.abi == crate::decompile::Abi::WindowsX64 {
            for (&address, site) in &mut self.sites {
                let Some(offset) = site.stack else { continue };
                if site.source_stack.is_some()
                    || !(8..40).contains(&offset)
                    || shared.contains(&offset)
                {
                    continue;
                }
                // MSVC's legacy REGREL records start after the prologue. A
                // parameter's unique home slot also accounts for its save at entry.
                if let Some(&((true, index), first)) = early_home.get(&offset) {
                    if address < first
                        && self.params[index]
                            .source_type
                            .as_ref()
                            .and_then(|ty| ty.size)
                            == Some(u64::from(site.stack_size))
                    {
                        site.source_stack = Some((true, index));
                    }
                }
            }
        }

        let mut needed = BTreeSet::new();
        for site in self.sites.values() {
            if site.source_stack.is_none() {
                if let Some(&(false, index)) = site.stack.and_then(|offset| self.slots.get(&offset))
                {
                    needed.insert(index);
                }
            }
        }
        let mut remapping = vec![None; self.locals.len()];
        self.locals = std::mem::take(&mut self.locals)
            .into_iter()
            .enumerate()
            .filter_map(|(index, variable)| {
                if index < old_locals && !needed.contains(&index) {
                    return None;
                }
                Some((index, variable))
            })
            .enumerate()
            .map(|(index, (old, variable))| {
                remapping[old] = Some(index);
                variable
            })
            .collect();
        for site in self.sites.values_mut() {
            if let Some((false, old)) = site.source_stack {
                site.source_stack = remapping[old].map(|index| (false, index));
            }
        }
        self.slots.retain(|_, (parameter, index)| {
            if *parameter {
                return true;
            }
            if let Some(new) = remapping[*index] {
                *index = new;
                true
            } else {
                false
            }
        });
    }

    fn parameters_slot(
        &self,
        variable: &DebugVariable,
        index: usize,
        scalar_prefix: bool,
        entry: u64,
    ) -> Option<usize> {
        let registers = self.abi.registers();
        variable.value_type.as_ref()?.representation?;
        for location in &variable.locations {
            if !location.range.contains(&entry) {
                continue;
            }
            if let Storage::Register(register) = location.storage {
                if let Some(position) = registers
                    .iter()
                    .position(|&expected| expected == register.full_register())
                {
                    return Some(position);
                }
            }
        }
        if self.abi == crate::decompile::Abi::WindowsX64 || scalar_prefix {
            Some(index)
        } else {
            None
        }
    }
}

fn width(ty: ValueType, mode: Mode) -> u32 {
    match ty {
        ValueType::Unsigned(bits) | ValueType::Signed(bits) => bits,
        ValueType::Pointer | ValueType::TypedPointer { .. } => mode.bitness(),
    }
}

fn match_binding(
    locations: &BTreeMap<StorageKey, Vec<LiveBinding>>,
    address: u64,
    offset: i64,
    word: i64,
    site: &SiteFacts,
) -> Option<Binding> {
    let keys = [
        offset
            .checked_sub(word)
            .map(|displacement| (0, displacement)),
        site.sp
            .and_then(|base| offset.checked_sub(base))
            .map(|displacement| (Register::RSP as u32, displacement)),
        site.bp
            .and_then(|base| offset.checked_sub(base))
            .map(|displacement| (Register::RBP as u32, displacement)),
    ];
    let valid = keys
        .into_iter()
        .flatten()
        .filter_map(|key| locations.get(&key))
        .flatten()
        .filter(|location| {
            location.range.contains(&address)
                && (site.stack_size == 0
                    || (location.scalar && location.size == Some(u64::from(site.stack_size))))
        });
    let mut binding = None;
    for candidate in valid {
        if binding.is_some_and(|binding| binding != candidate.binding) {
            return None;
        }
        binding = Some(candidate.binding);
    }
    binding
}

fn source_variable(
    variable: &DebugVariable,
    fallback_name: &str,
    fallback: Option<ValueType>,
    mode: Mode,
    used: &mut BTreeSet<String>,
) -> Variable {
    let source_name = (!variable.name.is_empty()).then(|| variable.name.clone());
    let plain = crate::decompile::identifier(&variable.name, 0);
    let really_plain = !variable.name.is_empty() && plain == variable.name;
    let register = matches!(
        plain.as_str(),
        "rax"
            | "rcx"
            | "rdx"
            | "rbx"
            | "rsp"
            | "rbp"
            | "rsi"
            | "rdi"
            | "eax"
            | "ecx"
            | "edx"
            | "ebx"
            | "esp"
            | "ebp"
            | "esi"
            | "edi"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
    );
    let base = if really_plain && !register && !plain.starts_with("__") {
        plain.as_str()
    } else {
        fallback_name
    };
    let mut name = base.to_owned();
    let mut variant = 2;
    while !used.insert(name.clone()) {
        name = format!("{base}_{variant}");
        variant += 1;
    }
    let source_type = variable.value_type.clone();
    let value_type = source_type
        .as_ref()
        .and_then(|ty| ty.representation)
        .or(fallback)
        .unwrap_or(ValueType::Unsigned(mode.bitness()));
    let location = variable.locations.first().map_or_else(
        || "no simple debug location".to_owned(),
        |location| match location.storage {
            Storage::Register(reg) => format!("{reg:?}").to_ascii_lowercase(),
            Storage::Relative(reg, offset) => format!("{reg:?}{offset:+#x}").to_ascii_lowercase(),
            Storage::Cfa(offset) => format!("CFA{offset:+#x}"),
        },
    );
    Variable {
        name,
        value_type,
        location,
        source_type,
        source_name,
    }
}
