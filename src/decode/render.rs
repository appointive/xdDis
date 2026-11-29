pub(super) mod arm64;
pub(super) mod riscv;

pub(super) fn line(mnemonic: &str, operands: impl IntoIterator<Item = String>) -> String {
    let mut text = mnemonic.to_owned();
    let mut separator = " ";
    for operand in operands {
        text.push_str(separator);
        text.push_str(&operand);
        separator = ", ";
    }
    text
}

pub(super) fn immediate(value: u64) -> String {
    if value < 10 {
        value.to_string()
    } else {
        format!("{value:#x}")
    }
}

pub(super) fn signed_immediate(value: i64) -> String {
    if value < 0 {
        format!("-{}", immediate(value.unsigned_abs()))
    } else {
        immediate(value as u64)
    }
}
