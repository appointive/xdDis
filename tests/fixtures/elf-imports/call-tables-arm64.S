.text
.p2align 2
.globl bounded
.type bounded, %function
bounded:
    stp x29, x30, [sp, #-16]!
    cmp w0, #2
    b.hi .Ldefault
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x9, [x8, w0, uxtw #3]
    blr x9
.Ldefault:
    ldp x29, x30, [sp], #16
    ret
.size bounded, .-bounded

.globl candidate
.type candidate, %function
candidate:
    stp x29, x30, [sp, #-16]!
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x9, [x8, w0, sxtw #3]
    mov x10, x9
    blr x10
    ldp x29, x30, [sp], #16
    ret
.size candidate, .-candidate

.globl shared_dispatch
.type shared_dispatch, %function
shared_dispatch:
    stp x29, x30, [sp, #-16]!
    cbz w1, .Ldispatch
    cmp w0, #1
    b.hi .Lshared_exit
.Ldispatch:
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x9, [x8, w0, uxtw #3]
    blr x9
.Lshared_exit:
    ldp x29, x30, [sp], #16
    ret
.size shared_dispatch, .-shared_dispatch

.globl clobbered
.type clobbered, %function
clobbered:
    stp x29, x30, [sp, #-16]!
    adrp x8, .Ltable
    add x8, x8, :lo12:.Ltable
    ldr x9, [x8, w0, uxtw #3]
    mov w9, w1
    blr x9
    ldp x29, x30, [sp], #16
    ret
.size clobbered, .-clobbered

.globl fixed_pointer
.type fixed_pointer, %function
fixed_pointer:
    stp x29, x30, [sp, #-16]!
    adrp x8, .Ltable
    ldr x9, [x8, :lo12:.Ltable]
    blr x9
    ldp x29, x30, [sp], #16
    ret
.size fixed_pointer, .-fixed_pointer

.globl writable
.type writable, %function
writable:
    stp x29, x30, [sp, #-16]!
    adrp x8, .Lmutable
    add x8, x8, :lo12:.Lmutable
    ldr x9, [x8, x0, lsl #3]
    blr x9
    ldp x29, x30, [sp], #16
    ret
.size writable, .-writable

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

.section .data.rel.ro,"aw",%progbits
.p2align 3
.Ltable:
    .quad local_a, local_b, local_a
    .quad local_c
    .quad 0
    .quad local_c

.data
.p2align 3
.Lmutable:
    .quad local_a, local_b

.section .note.GNU-stack,"",%progbits
