use super::{Image, Import, Mode, RuntimeMain, elf_dynamic};
use crate::decode::{
    AddressOrigin, Arm64AddressTracker, Disassembler, Flow, Syntax, arm64_elf_plt_slot,
    x64_thunk_slot, x86::X64FirstArgument, x86_import_operand,
};
use object::{
    elf,
    read::elf::{ElfFile64, FileHeader},
};

pub(super) fn find_main(image: &Image<'_>, file: &ElfFile64<'_>) -> Option<RuntimeMain> {
    let entry = image.entry?;
    if !matches!(image.mode, Mode::X64 | Mode::Arm64)
        || !image.import_slots.values().any(is_glibc_start)
    {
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
                let main = match first? {
                    AddressOrigin::Address(target) => target,
                    AddressOrigin::Load(slot) => {
                        elf_dynamic::relocated_code_pointer(image, file, slot).ok()??
                    }
                    AddressOrigin::IndexedLoad { .. } => return None,
                };
                return (main != entry
                    && main % image.mode.instruction_alignment() == 0
                    && image.code_at(main).is_some())
                .then_some(RuntimeMain {
                    address: main,
                    transfer: address,
                });
            }
            _ => return None,
        }
    }
    None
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
