.text
.p2align 2
.globl checked_value
.type checked_value, %function
checked_value:
    cbz w0, .Lalternate
    bl __stack_chk_fail
    mov w0, #77
    ret
.Lalternate:
    mov w0, #1
    ret
.size checked_value, .-checked_value

.section .note.GNU-stack,"",%progbits
