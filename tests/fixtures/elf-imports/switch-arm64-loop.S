.text
.p2align 2
.globl switch_in_loop
.type switch_in_loop, %function
switch_in_loop:
    stp x19, x30, [sp, #-16]!
    adrp x19, .Ltable
    add x19, x19, :lo12:.Ltable
    b .Lguard
.Lguard:
    cmp w0, #2
    b.hi .Ldefault
    ldrb w9, [x19, w0, uxtw]
    adr x10, .Lcase_a
    add x10, x10, w9, sxtb #2
    br x10
.Lcase_a:
    mov w0, w1
    nop
    b .Lguard
.Lcase_b:
    mov w0, #25
    b .Lexit
.Ldefault:
    mov w0, #-1
.Lexit:
    ldp x19, x30, [sp], #16
    ret
.size switch_in_loop, .-switch_in_loop

.section .rodata,"a",%progbits
.Ltable:
    .byte (.Lcase_a - .Lcase_a) / 4
    .byte (.Lcase_b - .Lcase_a) / 4
    .byte (.Ldefault - .Lcase_a) / 4

.section .note.GNU-stack,"",%progbits
