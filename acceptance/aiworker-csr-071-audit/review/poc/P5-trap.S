# exits 1 if the script group has an input (the cell is being spent), else 0 (it is being created)
.globl _start
_start:
  addi sp, sp, -16
  li t0, 8
  sd t0, 8(sp)
  mv a0, sp
  addi a1, sp, 8
  li a2, 0
  li a3, 0
  li a4, 0x0100000000000001
  li a5, 0
  li a7, 2081
  ecall
  li a7, 93
  beqz a0, 1f
  li a0, 0
  ecall
1:
  li a0, 1
  ecall
