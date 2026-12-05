.text
.p2align 2
.globl switch_spilled
.type switch_spilled, %function
switch_spilled:
    adrp x9, .Ltable
    add x9, x9, :lo12:.Ltable
    stp xzr, x9, [sp, #-32]!
    cbz w1, .Lother
    str w2, [sp, #16]
    b .Lguard
.Lother:
    stur w2, [sp, #20]
.Lguard:
    sub sp, sp, #16
    ands xzr, x2, x3
    cmp w0, #2
    b.hi .Ldefault
    ldr x9, [sp, #24]
    ldrh w10, [x9, w0, uxtw #1]
    adr x11, .Lcase_b
    add x11, x11, w10, sxth #2
    br x11
.Lcase_a:
    mov w0, #25
    b .Lexit
.Lcase_b:
    mov w0, #38
    b .Lexit
.Ldefault:
    mov w0, #-1
.Lexit:
    add sp, sp, #48
    ret
.size switch_spilled, .-switch_spilled

.section .rodata,"a",%progbits
.p2align 1
.Ltable:
    .hword (.Lcase_a - .Lcase_b) / 4
    .hword (.Lcase_b - .Lcase_b) / 4
    .hword (.Ldefault - .Lcase_b) / 4

.section .note.GNU-stack,"",%progbits
