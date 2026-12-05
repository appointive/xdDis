.text
.p2align 2
.globl got_tail
.type got_tail, %function
got_tail:
    adrp x8, :got:strlen
    ldr x8, [x8, :got_lo12:strlen]
    mov x9, x8
    br x9
.size got_tail, .-got_tail

.globl got_call
.type got_call, %function
got_call:
    stp x29, x30, [sp, #-16]!
    adrp x8, :got:memcmp
    ldr x9, [x8, :got_lo12:memcmp]
    blr x9
    ldp x29, x30, [sp], #16
    ret
.size got_call, .-got_call

.globl callback_from_data
.type callback_from_data, %function
callback_from_data:
    adrp x8, :got:environ
    ldr x8, [x8, :got_lo12:environ]
    br x8
.size callback_from_data, .-callback_from_data

.globl clobbered_pointer
.type clobbered_pointer, %function
clobbered_pointer:
    adrp x8, :got:strlen
    ldr x8, [x8, :got_lo12:strlen]
    mov w8, w0
    br x8
.size clobbered_pointer, .-clobbered_pointer

.globl after_call
.type after_call, %function
after_call:
    adrp x8, :got:strlen
    ldr x8, [x8, :got_lo12:strlen]
    bl .Lreturn
    br x8
.size after_call, .-after_call

.globl shared_tail
.type shared_tail, %function
shared_tail:
    cbz x0, .Lindirect
    adrp x8, :got:strlen
    ldr x8, [x8, :got_lo12:strlen]
.Lindirect:
    br x8
.size shared_tail, .-shared_tail

.Lreturn:
    ret

.section .note.GNU-stack,"",%progbits
