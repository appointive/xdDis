.text
.globl jump_embedded_pair
.type jump_embedded_pair, @function
jump_embedded_pair:
    tail merge_embedded
.size jump_embedded_pair, .-jump_embedded_pair
