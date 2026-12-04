    .section .text.entry
    .globl _start
# 顶层架构资源使用的 RISC-V 早期汇编入口。
# 它设置已知内核栈，输出一个很小的 UART 标记，然后跳入 Rust。
# _start 是内核最早执行的入口，负责建立栈并跳入 Rust 启动代码。
_start:
    la sp, boot_stack_top
    call boot_uart_marker
    call rust_main
# 如果 Rust 意外返回，就停驻 hart，避免继续落入未知内存。
1:
    wfi
    j 1b

# boot_uart_marker 在 UART 上输出早期启动标记，方便判断内核是否进入汇编入口。
boot_uart_marker:
# 直接写 UART，让 Rust 日志建立之前的最早期启动也可见。
    li t0, 0x10000000
    la t1, boot_msg
2:
    lbu t2, 0(t1)
    beqz t2, 3f
    sb t2, 0(t0)
    addi t1, t1, 1
    j 2b
3:
    ret

    .section .rodata
# boot_msg 保存用户态或启动阶段要输出的测试字符串。
boot_msg:
    .asciz "[boot.S] entered v46e elf-loader\n"

    .section .boot_stack, "aw", @nobits
    .align 12
    .globl boot_stack
# boot_stack 预留专用栈空间，避免早期启动或 trap 处理复用未知内存。
boot_stack:
    .space 65536
    .globl boot_stack_top
# boot_stack_top 指向专用栈顶，入口代码会把 sp 切换到这里。
boot_stack_top:
