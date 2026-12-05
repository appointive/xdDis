.text
.p2align 5
.globl _start
.type _start, @function
_start:
    call setup_gp
    mv a5, a0
#ifdef DIRECT_MAIN
    lla a0, application
#else
    lga a0, application
#endif
#if __riscv_xlen == 64
    ld a1, 0(sp)
#else
    lw a1, 0(sp)
#endif
    addi a2, sp, __riscv_xlen / 8
    andi sp, sp, -16
    li a3, 0
    li a4, 0
    mv a6, sp
    call __libc_start_main@plt
    ebreak
.size _start, .-_start

setup_gp:
    lla gp, fixture_gp
    ret

.p2align 5
.type application, @function
application:
    bnez a1, .Lgot_tail
    lla a0, message
    tail puts@plt
.Lgot_tail:
    lga t3, puts
    jr t3
.size application, .-application

.section .rodata
message:
    .asciz "fixture"
.data
fixture_gp:
    .word 0
