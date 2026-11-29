use xddis::{
    decode::{Disassembler, Flow, Syntax},
    image::Mode,
};

fn check_encodings(mode: Mode, samples: &[&[u8]]) {
    let mut builtin = Disassembler::new(mode, Syntax::Intel);
    for bytes in samples {
        let ours = builtin.decode(bytes, 0x1000).unwrap();
        assert_eq!(ours.bytes, *bytes, "{}", ours.text);
        assert_eq!(ours.end(), 0x1000 + bytes.len() as u64, "{}", ours.text);
    }
}

#[test]
fn x86_decodes_full_instruction_boundaries() {
    check_encodings(
        Mode::X64,
        &[
            &[0x90],
            &[0xc3],
            &[0xcc],
            &[0xf4],
            &[0x0f, 0x0b],
            &[0xc2, 0x10, 0],
            &[0x41, 0x50],
            &[0x41, 0x5f],
            &[0xb8, 0x10, 0, 0, 0],
            &[0x48, 0x8b, 0xc1],
            &[0x48, 0x8b, 0x45, 0xf8],
            &[0x48, 0x63, 0x04, 0x82],
            &[0xff, 0x25, 0x10, 0, 0, 0],
            &[0xff, 0x24, 0xcd, 0x40, 0x10, 0, 0],
            &[0x48, 0x8b, 0x04, 0x25, 0xf0, 0xff, 0xff, 0xff],
            &[0x4c, 0x8d, 0x05, 0x10, 0, 0, 0],
            &[0x83, 0xf9, 0x02],
            &[0x74, 0xfc],
            &[0xff, 0xd2],
            &[0xe8, 0x05, 0, 0, 0],
            &[0x0f, 0x87, 3, 0, 0, 0],
        ],
    );
    check_encodings(
        Mode::X86,
        &[&[0x55], &[0x89, 0xe5], &[0xeb, 0xfc], &[0xff, 0xe0]],
    );
}

#[test]
fn arm64_decodes_fixed_width_instructions() {
    let words = [
        0xd503201f_u32,
        0x94000004,
        0x54ffffc1,
        0x3607ffc0,
        0xd65f03c0,
        0xd63f0040,
        0x90000000,
        0x10000040,
        0x580000a1,
        0x91000400,
        0x52800040,
        0xa9bf7bfd,
        0xa8c17bfd,
        0xf94007e0,
        0xaa0103e0,
        0x4a010000,
    ];
    let bytes: Vec<_> = words.into_iter().map(u32::to_le_bytes).collect();
    check_encodings(
        Mode::Arm64,
        &bytes.iter().map(|word| &word[..]).collect::<Vec<_>>(),
    );
}

#[test]
fn riscv_builtin_covers_standard_and_compressed_encodings() {
    let words = [
        0x0005_0463_u32,
        0x00c0_00ef,
        0x0000_8067,
        0x0010_0073,
        0xffc5_0513,
        0x0041_2503,
        0x00a1_2223,
        0x0000_1517,
    ];
    let bytes: Vec<_> = words.into_iter().map(u32::to_le_bytes).collect();
    check_encodings(
        Mode::RiscV64,
        &bytes.iter().map(|word| &word[..]).collect::<Vec<_>>(),
    );
    check_encodings(
        Mode::RiscV32,
        &[&[0x11, 0x20], &[0xfd, 0xbf], &[0x82, 0x80]],
    );
    check_encodings(Mode::RiscV64, &[&[0x11, 0xc1], &[1, 0], &[0x82, 0x80]]);
}

#[test]
fn strict_builtin_stops_at_unsupported_bytes_and_formats_its_own_output() {
    let mut builtin = Disassembler::new(Mode::X64, Syntax::Intel);
    let simd = [0x66, 0x0f, 0xef, 0xc0];
    assert_eq!(builtin.decode(&simd, 0).unwrap().text, "pxor xmm0, xmm0");
    assert!(builtin.decode(&[0x0f, 0xff], 0).is_err());
    assert!(builtin.decode(&[0xe8, 0], 0x1000).is_err());
    let instruction = builtin.decode(&[0x4d, 0x89, 0xc8], 0x1000).unwrap();
    assert_eq!(instruction.text, "mov r8, r9");
    assert_eq!(instruction.flow, Flow::Next);
}
