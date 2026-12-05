.text
.globl jump_stack
.type jump_stack, @function
jump_stack:
    tail consume_stack
.size jump_stack, .-jump_stack

.globl jump_pair
.type jump_pair, @function
jump_pair:
    tail mix_pair
.size jump_pair, .-jump_pair

#if __riscv_xlen == 64
#define LOAD ld
#define STORE sd
#define FRAME 32
#define SECOND 8
#define THIRD 16
#define LINK 24
#else
#define LOAD lw
#define STORE sw
#define FRAME 16
#define SECOND 4
#define THIRD 8
#define LINK 12
#endif

.globl join_stack
.type join_stack, @function
join_stack:
    addi sp, sp, -FRAME
    STORE ra, LINK(sp)
    STORE a1, SECOND(sp)
    beqz a0, .Lleft
    li t0, 0x55
    STORE t0, 0(sp)
    li t1, 0x1234
    j .Ljoin
.Lleft:
    li t0, 0x55
    STORE t0, 0(sp)
    li t1, 0x5678
.Ljoin:
    STORE t1, THIRD(sp)
    li a1, 1
    li a2, 2
    li a3, 3
    li a4, 4
    li a5, 5
    li a6, 6
    li a7, 7
    call consume_stack
    LOAD ra, LINK(sp)
    addi sp, sp, FRAME
    ret
.size join_stack, .-join_stack
