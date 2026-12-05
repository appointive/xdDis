.text
.p2align 2
.globl _start
.type _start, %function
_start:
    mov x29, xzr
    mov x30, xzr
    mov x5, x0
    ldr x1, [sp]
    add x2, sp, #8
    mov x6, sp
    adrp x0, :got:application
    ldr x0, [x0, :got_lo12:application]
    movz x3, #0
    movz x4, #0
    bl __libc_start_main
    brk #0
.size _start, .-_start

.type application, %function
application:
    cmp w0, #1
    cset w0, gt
    ret
.size application, .-application

.section .data.rel.ro,"aw",%progbits
.p2align 3
    .quad application

.section .note.GNU-stack,"",%progbits
