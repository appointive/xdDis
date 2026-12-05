.text
.p2align 2
.globl via_helper
.type via_helper, %function
via_helper:
    stp x29, x30, [sp, #-16]!
    bl select_key
    tbnz w0, #31, .Lhelper_exit
    bl dispatcher
.Lhelper_exit:
    ldp x29, x30, [sp], #16
    ret
.size via_helper, .-via_helper

.globl via_constant
.type via_constant, %function
via_constant:
    stp x29, x30, [sp, #-16]!
    mov w0, #1
    bl dispatcher
    ldp x29, x30, [sp], #16
    ret
.size via_constant, .-via_constant

.globl via_unknown
.type via_unknown, %function
via_unknown:
    stp x29, x30, [sp, #-16]!
    bl dispatcher
    ldp x29, x30, [sp], #16
    ret
.size via_unknown, .-via_unknown

.globl direct_selector
.type direct_selector, %function
direct_selector:
    stp x19, x30, [sp, #-16]!
    bl select_key
    tbnz w0, #31, .Ldirect_exit
    mov w19, w0
    bl scratch
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x8, [x8, w19, sxtw #3]
    blr x8
.Ldirect_exit:
    ldp x19, x30, [sp], #16
    ret
.size direct_selector, .-direct_selector

.globl volatile_selector
.type volatile_selector, %function
volatile_selector:
    stp x29, x30, [sp, #-16]!
    bl select_key
    tbnz w0, #31, .Lvolatile_exit
    mov w9, w0
    bl scratch
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x8, [x8, w9, sxtw #3]
    blr x8
.Lvolatile_exit:
    ldp x29, x30, [sp], #16
    ret
.size volatile_selector, .-volatile_selector

.type dispatcher, %function
dispatcher:
    stp x19, x30, [sp, #-16]!
    mov w19, w0
    bl scratch
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x8, [x8, w19, sxtw #3]
    blr x8
    ldp x19, x30, [sp], #16
    ret
.size dispatcher, .-dispatcher

.type select_key, %function
select_key:
    adrp x2, .Lkeys
    add x2, x2, :lo12:.Lkeys
    mov w3, #0
.Lnext:
    ldrb w4, [x2], #1
    cbz w4, .Lmissing
    cmp w0, w4
    b.eq .Lmatched
    add w3, w3, #1
    b .Lnext
.Lmatched:
    mov w5, #2
    mul w6, w3, w5
    ands wzr, w6, w5, lsr #1
    b.ne .Lunexpected
    lsr w0, w6, #1
    ret
.Lunexpected:
    mov w0, #99
    ret
.Lmissing:
    mov w0, #-1
    ret
.size select_key, .-select_key

.type scratch, %function
scratch:
    mov w9, #7
    ret
.size scratch, .-scratch

.type local_a, %function
local_a:
    mov w0, #1
    ret
.size local_a, .-local_a
.type local_b, %function
local_b:
    mov w0, #2
    ret
.size local_b, .-local_b
.type local_c, %function
local_c:
    mov w0, #3
    ret
.size local_c, .-local_c

.section .rodata,"a",%progbits
.Lkeys:
    .ascii "abc"
    .byte 0

.section .data.rel.ro,"aw",%progbits
.p2align 3
.Ltable:
    .quad local_a, local_b, local_a, local_c

.section .note.GNU-stack,"",%progbits
