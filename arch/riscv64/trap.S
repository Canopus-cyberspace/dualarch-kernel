    .section .text
    .globl __alltraps
    .globl __restore
    .globl trap_stack_top

# 在内核 trap 栈上保存完整 supervisor trap frame，然后调用 Rust。
# __alltraps 保存用户态寄存器和 trap CSR，然后把 trap frame 交给 Rust 处理。
__alltraps:
    csrrw sp, sscratch, sp
    addi sp, sp, -272

    sd x1,   8(sp)
    csrr t0, sscratch
    sd t0,  16(sp)
    sd x3,  24(sp)
    sd x4,  32(sp)
    sd x5,  40(sp)
    sd x6,  48(sp)
    sd x7,  56(sp)
    sd x8,  64(sp)
    sd x9,  72(sp)
    sd x10, 80(sp)
    sd x11, 88(sp)
    sd x12, 96(sp)
    sd x13, 104(sp)
    sd x14, 112(sp)
    sd x15, 120(sp)
    sd x16, 128(sp)
    sd x17, 136(sp)
    sd x18, 144(sp)
    sd x19, 152(sp)
    sd x20, 160(sp)
    sd x21, 168(sp)
    sd x22, 176(sp)
    sd x23, 184(sp)
    sd x24, 192(sp)
    sd x25, 200(sp)
    sd x26, 208(sp)
    sd x27, 216(sp)
    sd x28, 224(sp)
    sd x29, 232(sp)
    sd x30, 240(sp)
    sd x31, 248(sp)

    csrr t0, sstatus
    sd t0, 256(sp)

    csrr t0, sepc
    sd t0, 264(sp)

    mv a0, sp
    call rust_trap_handler

    mv a0, sp
    j __restore

# 恢复保存的 trap frame，并通过 `sret` 返回。
# __restore 从 trap frame 恢复寄存器和 CSR，最后通过 sret 返回用户态。
__restore:
    mv sp, a0

    la t0, trap_stack_top
    csrw sscratch, t0

    ld t0, 256(sp)
    csrw sstatus, t0

    ld t0, 264(sp)
    csrw sepc, t0

    ld x1,   8(sp)
    ld x3,  24(sp)
    ld x4,  32(sp)
    ld x5,  40(sp)
    ld x6,  48(sp)
    ld x7,  56(sp)
    ld x8,  64(sp)
    ld x9,  72(sp)
    ld x10, 80(sp)
    ld x11, 88(sp)
    ld x12, 96(sp)
    ld x13, 104(sp)
    ld x14, 112(sp)
    ld x15, 120(sp)
    ld x16, 128(sp)
    ld x17, 136(sp)
    ld x18, 144(sp)
    ld x19, 152(sp)
    ld x20, 160(sp)
    ld x21, 168(sp)
    ld x22, 176(sp)
    ld x23, 184(sp)
    ld x24, 192(sp)
    ld x25, 200(sp)
    ld x26, 208(sp)
    ld x27, 216(sp)
    ld x28, 224(sp)
    ld x29, 232(sp)
    ld x30, 240(sp)
    ld x31, 248(sp)

    ld x2, 16(sp)
    sret

    .section .trap_stack, "aw", @nobits
    .align 12
# trap_stack 预留专用栈空间，避免早期启动或 trap 处理复用未知内存。
trap_stack:
    .space 4096 * 16
# trap_stack_top 指向专用栈顶，入口代码会把 sp 切换到这里。
trap_stack_top:
