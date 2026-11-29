#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(clippy::upper_case_acronyms)] // Match the architectural register names.
pub(crate) enum Register {
    #[default]
    None,
    AL,
    CL,
    DL,
    BL,
    SPL,
    BPL,
    SIL,
    DIL,
    R8L,
    R9L,
    R10L,
    R11L,
    R12L,
    R13L,
    R14L,
    R15L,
    AX,
    CX,
    DX,
    BX,
    SP,
    BP,
    SI,
    DI,
    R8W,
    R9W,
    R10W,
    R11W,
    R12W,
    R13W,
    R14W,
    R15W,
    EAX,
    ECX,
    EDX,
    EBX,
    ESP,
    EBP,
    ESI,
    EDI,
    R8D,
    R9D,
    R10D,
    R11D,
    R12D,
    R13D,
    R14D,
    R15D,
    RAX,
    RCX,
    RDX,
    RBX,
    RSP,
    RBP,
    RSI,
    RDI,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    AH,
    CH,
    DH,
    BH,
    EIP,
    RIP,
    ES,
    CS,
    SS,
    DS,
    FS,
    GS,
    XMM0,
    XMM1,
    XMM2,
    XMM3,
    XMM4,
    XMM5,
    XMM6,
    XMM7,
    XMM8,
    XMM9,
    XMM10,
    XMM11,
    XMM12,
    XMM13,
    XMM14,
    XMM15,
    XMM16,
    XMM17,
    XMM18,
    XMM19,
    XMM20,
    XMM21,
    XMM22,
    XMM23,
    XMM24,
    XMM25,
    XMM26,
    XMM27,
    XMM28,
    XMM29,
    XMM30,
    XMM31,
    YMM0,
    YMM1,
    YMM2,
    YMM3,
    YMM4,
    YMM5,
    YMM6,
    YMM7,
    YMM8,
    YMM9,
    YMM10,
    YMM11,
    YMM12,
    YMM13,
    YMM14,
    YMM15,
    YMM16,
    YMM17,
    YMM18,
    YMM19,
    YMM20,
    YMM21,
    YMM22,
    YMM23,
    YMM24,
    YMM25,
    YMM26,
    YMM27,
    YMM28,
    YMM29,
    YMM30,
    YMM31,
    ZMM0,
    ZMM1,
    ZMM2,
    ZMM3,
    ZMM4,
    ZMM5,
    ZMM6,
    ZMM7,
    ZMM8,
    ZMM9,
    ZMM10,
    ZMM11,
    ZMM12,
    ZMM13,
    ZMM14,
    ZMM15,
    ZMM16,
    ZMM17,
    ZMM18,
    ZMM19,
    ZMM20,
    ZMM21,
    ZMM22,
    ZMM23,
    ZMM24,
    ZMM25,
    ZMM26,
    ZMM27,
    ZMM28,
    ZMM29,
    ZMM30,
    ZMM31,
    MM0,
    MM1,
    MM2,
    MM3,
    MM4,
    MM5,
    MM6,
    MM7,
    ST0,
    ST1,
    ST2,
    ST3,
    ST4,
    ST5,
    ST6,
    ST7,
    K0,
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
}

use Register::*;

const INTEGER: [[Register; 16]; 4] = [
    [
        AL, CL, DL, BL, SPL, BPL, SIL, DIL, R8L, R9L, R10L, R11L, R12L, R13L, R14L, R15L,
    ],
    [
        AX, CX, DX, BX, SP, BP, SI, DI, R8W, R9W, R10W, R11W, R12W, R13W, R14W, R15W,
    ],
    [
        EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, R8D, R9D, R10D, R11D, R12D, R13D, R14D, R15D,
    ],
    [
        RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15,
    ],
];
const HIGH: [Register; 4] = [AH, CH, DH, BH];
const XMM: [Register; 32] = [
    XMM0, XMM1, XMM2, XMM3, XMM4, XMM5, XMM6, XMM7, XMM8, XMM9, XMM10, XMM11, XMM12, XMM13, XMM14,
    XMM15, XMM16, XMM17, XMM18, XMM19, XMM20, XMM21, XMM22, XMM23, XMM24, XMM25, XMM26, XMM27,
    XMM28, XMM29, XMM30, XMM31,
];
const YMM: [Register; 32] = [
    YMM0, YMM1, YMM2, YMM3, YMM4, YMM5, YMM6, YMM7, YMM8, YMM9, YMM10, YMM11, YMM12, YMM13, YMM14,
    YMM15, YMM16, YMM17, YMM18, YMM19, YMM20, YMM21, YMM22, YMM23, YMM24, YMM25, YMM26, YMM27,
    YMM28, YMM29, YMM30, YMM31,
];
const ZMM: [Register; 32] = [
    ZMM0, ZMM1, ZMM2, ZMM3, ZMM4, ZMM5, ZMM6, ZMM7, ZMM8, ZMM9, ZMM10, ZMM11, ZMM12, ZMM13, ZMM14,
    ZMM15, ZMM16, ZMM17, ZMM18, ZMM19, ZMM20, ZMM21, ZMM22, ZMM23, ZMM24, ZMM25, ZMM26, ZMM27,
    ZMM28, ZMM29, ZMM30, ZMM31,
];
const MM: [Register; 8] = [MM0, MM1, MM2, MM3, MM4, MM5, MM6, MM7];

impl Register {
    pub(super) fn opmask(index: u8) -> Self {
        [K0, K1, K2, K3, K4, K5, K6, K7][usize::from(index)]
    }
    pub(super) fn st(index: u8) -> Self {
        [ST0, ST1, ST2, ST3, ST4, ST5, ST6, ST7][usize::from(index)]
    }

    pub(super) fn st_index(self) -> Option<usize> {
        let id = self as usize;
        (ST0 as usize..=ST7 as usize)
            .contains(&id)
            .then(|| id - ST0 as usize)
    }

    pub(super) fn integer(id: u8, width: usize, rex: bool) -> Self {
        if width == 1 && !rex && (4..8).contains(&id) {
            return HIGH[(id - 4) as usize];
        }
        let class = match width {
            1 => 0,
            2 => 1,
            4 => 2,
            8 => 3,
            _ => return None,
        };
        INTEGER[class][id as usize]
    }

    pub(super) fn vector(id: u8, width: usize) -> Self {
        match width {
            8 => MM.get(id as usize).copied().unwrap_or(None),
            16 => XMM[id as usize],
            32 => YMM[id as usize],
            64 => ZMM[id as usize],
            _ => None,
        }
    }

    pub(crate) fn size(self) -> usize {
        let id = self as usize;
        match self {
            EIP => 4,
            RIP => 8,
            ES | CS | SS | DS | FS | GS => 2,
            _ if (AL as usize..=R15 as usize).contains(&id) => 1 << ((id - AL as usize) / 16),
            _ if (AH as usize..=BH as usize).contains(&id) => 1,
            _ if (XMM0 as usize..=ZMM31 as usize).contains(&id) => {
                16 << ((id - XMM0 as usize) / 32)
            }
            _ if (MM0 as usize..=MM7 as usize).contains(&id) => 8,
            _ if self.st_index().is_some() => 10,
            _ if (K0 as usize..=K7 as usize).contains(&id) => 8,
            _ => 0,
        }
    }

    pub(crate) fn vector_index(self) -> Option<u8> {
        let id = self as usize;
        (XMM0 as usize..=ZMM31 as usize)
            .contains(&id)
            .then(|| ((id - XMM0 as usize) % 32) as u8)
    }

    pub(crate) fn opmask_index(self) -> Option<u8> {
        let id = self as usize;
        (K0 as usize..=K7 as usize)
            .contains(&id)
            .then(|| (id - K0 as usize) as u8)
    }

    pub(crate) fn is_gpr(self) -> bool {
        (AL as usize..=BH as usize).contains(&(self as usize))
    }

    pub(crate) fn is_gpr32(self) -> bool {
        self.is_gpr() && self.size() == 4
    }
    pub(crate) fn is_gpr64(self) -> bool {
        self.is_gpr() && self.size() == 8
    }

    pub(crate) fn number(self) -> usize {
        if (AH as usize..=BH as usize).contains(&(self as usize)) {
            self as usize - AH as usize
        } else if self.is_gpr() {
            (self as usize - AL as usize) & 15
        } else {
            0
        }
    }

    pub(crate) fn full_register(self) -> Self {
        if self.is_gpr() {
            INTEGER[3][self.number()]
        } else {
            self
        }
    }

    pub(crate) fn full_register32(self) -> Self {
        if self.is_gpr() {
            INTEGER[2][self.number()]
        } else {
            self
        }
    }
}
