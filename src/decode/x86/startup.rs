use super::{InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register, decode};
use crate::{
    decode::{AddressOrigin, Instruction},
    image::Mode,
};

pub(crate) struct X64FirstArgument {
    origin: Option<AddressOrigin>,
    fixed_address: bool,
    effects: InstructionInfoFactory,
}

impl X64FirstArgument {
    pub(crate) fn new(fixed_address: bool) -> Self {
        Self {
            origin: None,
            fixed_address,
            effects: InstructionInfoFactory::new(),
        }
    }

    pub(crate) fn observe(&mut self, instruction: &Instruction) {
        let Some(machine) = decode(Mode::X64, &instruction.bytes, instruction.address) else {
            self.origin = None;
            return;
        };
        let destination = machine.op0_register();
        let pc_relative = machine.memory_base() == Register::RIP;
        if destination.full_register() == Register::RDI {
            match (machine.mnemonic(), destination, machine.op1_kind()) {
                (Mnemonic::Lea, Register::RDI, OpKind::Memory) if pc_relative => {
                    self.origin = Some(AddressOrigin::Address(machine.ip_rel_memory_address()));
                    return;
                }
                (Mnemonic::Mov, Register::RDI, OpKind::Memory)
                    if pc_relative && machine.memory_size().size() == 8 =>
                {
                    self.origin = instruction.memory_target.map(AddressOrigin::Load);
                    return;
                }
                (
                    Mnemonic::Mov,
                    Register::RDI | Register::EDI,
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64,
                ) if self.fixed_address => {
                    self.origin = Some(AddressOrigin::Address(machine.immediate(1)));
                    return;
                }
                _ => {}
            }
        }
        if machine.mnemonic() == Mnemonic::Unknown
            || self
                .effects
                .info(&machine)
                .used_registers()
                .iter()
                .any(|access| {
                    access.register().full_register() == Register::RDI
                        && matches!(
                            access.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        )
                })
        {
            self.origin = None;
        }
    }

    pub(crate) fn first_argument(&self) -> Option<AddressOrigin> {
        self.origin
    }
}
