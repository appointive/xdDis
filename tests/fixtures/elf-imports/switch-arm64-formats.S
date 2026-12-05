.text
.p2align 2
.globl switch_relative16
.type switch_relative16, %function
switch_relative16:
    add w8, w0, #3
    cmp w8, #2
    b.hi .Ldefault16
    adrp x9, .Ltable16
    add x9, x9, :lo12:.Ltable16
    ldrh w10, [x9, w8, uxtw #1]
    adr x11, .Lcase16b
    add x11, x11, w10, sxth #2
    br x11
.Lcase16a:
    stp x29, x30, [sp, #-16]!
    adrp x9, .Lcallback_slot
    ldr x9, [x9, :lo12:.Lcallback_slot]
    blr x9
    ldp x29, x30, [sp], #16
    ret
.Lcase16b:
    mov w0, #51
    ret
.Ldefault16:
    mov w0, #-1
    ret
.size switch_relative16, .-switch_relative16

.type local_callback, %function
local_callback:
    mov w0, #100
    ret
.size local_callback, .-local_callback

.globl switch_relative32
.type switch_relative32, %function
switch_relative32:
    cmp x0, #2
    b.ls .Ldispatch32
.Ldefault32:
    mov w0, #-1
    ret
.Ldispatch32:
    adrp x9, .Ltable32
    add x9, x9, :lo12:.Ltable32
    ldrsw x10, [x9, x0, lsl #2]
    adr x11, .Lcase32b
    add x11, x11, x10
    br x11
.Lcase32a:
    mov w0, #70
    ret
.Lcase32b:
    mov w0, #83
    ret
.size switch_relative32, .-switch_relative32

.section .rodata,"a",%progbits
.p2align 1
.Ltable16:
    .hword (.Lcase16a - .Lcase16b) / 4
    .hword (.Lcase16b - .Lcase16b) / 4
    .hword (.Lcase16a - .Lcase16b) / 4
.p2align 2
.Ltable32:
    .word .Lcase32a - .Lcase32b
    .word .Lcase32b - .Lcase32b
    .word .Ldefault32 - .Lcase32b

.section .data.rel.ro,"aw",%progbits
.p2align 3
.Lcallback_slot:
    .quad local_callback

.section .note.GNU-stack,"",%progbits
