use super::{Image, Import, Mode, RuntimeMain, elf_dynamic};
use crate::decode::{
    AddressOrigin, Arm64AddressTracker, Disassembler, Flow, Syntax, arm64_elf_plt_slot,
    paired_transfer, riscv, x64_thunk_slot, x86::X64FirstArgument, x86_import_operand,
};
use object::{
    Endianness, elf,
    read::elf::{ElfFile, FileHeader},
};

pub(super) fn find_main<Elf: FileHeader<Endian = Endianness>>(
    image: &Image<'_>,
    file: &ElfFile<'_, Elf>,
) -> Option<RuntimeMain> {
    let entry = image.entry?;
    if !image.import_slots.values().any(is_glibc_start) {
        return None;
    }
    if image.mode.is_riscv() {
        return find_riscv_main(image, file, entry);
    }
    if !matches!(image.mode, Mode::X64 | Mode::Arm64) {
        return None;
    }

    let fixed_address = file.elf_header().e_type(file.endian()) == elf::ET_EXEC;
    let mut decoder = Disassembler::new(image.mode, Syntax::Intel);
    let mut x86 = X64FirstArgument::new(fixed_address);
    let mut arm64 = Arm64AddressTracker::default();
    let mut address = entry;
    for _ in 0..32 {
        let instruction = image.decode_at(&mut decoder, address).ok()?;
        let first = if image.mode == Mode::Arm64 {
            arm64.first_argument()
        } else {
            x86.first_argument()
        };
        let indirect = if image.mode == Mode::Arm64 {
            arm64.transfer_slot(&instruction)
        } else {
            x86_import_operand(&instruction, image.mode)
        };
        match instruction.flow {
            Flow::Next => {
                if image.mode == Mode::X64 {
                    x86.observe(&instruction);
                }
                address = instruction.end();
            }
            Flow::Call { target } | Flow::Jump { target } => {
                let slot = if let Some(target) = target {
                    let bytes = image.code_at(target)?;
                    if image.mode == Mode::Arm64 {
                        arm64_elf_plt_slot(target, bytes)?
                    } else {
                        x64_thunk_slot(&mut decoder, target, bytes)?
                    }
                } else {
                    indirect?
                };
                let import = image.import_slots.get(&slot)?;
                if !is_glibc_start(import) {
                    return None;
                }
                return verified_main(image, file, entry, address, first?);
            }
            _ => return None,
        }
    }
    None
}

fn find_riscv_main<Elf: FileHeader<Endian = Endianness>>(
    image: &Image<'_>,
    file: &ElfFile<'_, Elf>,
    entry: u64,
) -> Option<RuntimeMain> {
    let mut decoder = Disassembler::new(image.mode, Syntax::Intel);
    let mut tracker = riscv::AddressTracker::new(image.mode);
    let mut previous = None;
    let mut skipped_gp_setup = false;
    let mut address = entry;
    for _ in 0..32 {
        let instruction = image.decode_at(&mut decoder, address).ok()?;
        let first = tracker.first_argument();
        let slot = tracker.transfer_slot(&instruction);
        let flow = previous
            .as_ref()
            .and_then(|previous| paired_transfer(image.mode, previous, &instruction))
            .unwrap_or(instruction.flow);
        match flow {
            Flow::Next => {}
            Flow::Call { target } | Flow::Jump { target } => {
                let slot = if let Some(target) = target {
                    let code = image.code_at(target)?;
                    if !skipped_gp_setup
                        && matches!(flow, Flow::Call { .. })
                        && riscv::links_ra(&instruction)
                        && riscv::loads_gp(code)
                    {
                        skipped_gp_setup = true;
                        address = instruction.fallthrough(image.mode);
                        previous = None;
                        continue;
                    }
                    riscv::elf_plt_slot(image.mode, target, code)?
                } else {
                    slot?
                };
                if !is_glibc_start(image.import_slots.get(&slot)?) {
                    return None;
                }
                return verified_main(image, file, entry, address, first?);
            }
            _ => return None,
        }
        address = instruction.fallthrough(image.mode);
        previous = Some(instruction);
    }
    None
}

fn verified_main<Elf: FileHeader<Endian = Endianness>>(
    image: &Image<'_>,
    file: &ElfFile<'_, Elf>,
    entry: u64,
    transfer: u64,
    first: AddressOrigin,
) -> Option<RuntimeMain> {
    let main = match first {
        AddressOrigin::Address(target) => target,
        AddressOrigin::Load(slot) => {
            elf_dynamic::relocated_code_pointer(image, file, slot).ok()??
        }
        AddressOrigin::IndexedLoad { .. } => return None,
    };
    (main != entry
        && main % image.mode.instruction_alignment() == 0
        && image.code_at(main).is_some())
    .then_some(RuntimeMain {
        address: main,
        transfer,
    })
}

fn is_glibc_start(import: &Import) -> bool {
    import.name == "__libc_start_main"
        && import.library == "libc.so.6"
        && import.function == Some(true)
        && import
            .version
            .as_ref()
            .is_some_and(|version| version.starts_with("GLIBC_"))
}
