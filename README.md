# DualArch Kernel

团队开发的 Rust `no_std` 教学内核，适配 RISC-V64 和 LoongArch64。内核包含双架构启动、异常处理、用户态 ELF 加载、调度、地址空间和写时复制，也包括 VFS、VirtIO 块设备与 Linux ABI 系统调用。

## 构建

在 Linux 或 WSL 安装 Bash、Make 和 Rust，然后运行以下命令。

```bash
rustup target add riscv64gc-unknown-none-elf loongarch64-unknown-none
make all
```

`kernel-rv` 与 `kernel-la` 是生成的内核产物。用对应架构的 QEMU 和匹配的测试镜像启动。源代码来自项目 Git 仓库 `official-clean` 版本。
