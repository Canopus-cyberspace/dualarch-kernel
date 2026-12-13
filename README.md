# DualArch Kernel

团队开发的 Rust `no_std` 教学内核，适配 RISC-V64 和 LoongArch64。内核包含双架构启动、异常处理、用户态 ELF 加载、调度、地址空间和写时复制，也包括 VFS、VirtIO 块设备与 Linux ABI 系统调用。

## Fork 写时复制

- **共用的帧规则。**[COW 引用表](source/core/mm/cow_refs.rs)以物理页帧地址登记共享关系。首次共享同时计入父页和子页，继续 fork 增加同一条记录。按页帧号散列到 8192 个固定槽，冲突时线性探测。最后一个引用移除时，仅将探测路径经过空洞的记录前移，保持后续查找可达。整个过程不申请堆内存。
- **写入缺页。**只有一个引用时，就地恢复该页的写权限。仍有共享者时，申请并复制新帧，更新页表并刷新 TLB，然后释放旧引用。最后一个映射退出时，旧帧才可以被回收。
- **架构边界。**[RISC-V](source/arch/riscv64/mmu/user_memory.rs) 和 [LoongArch64](source/arch/loongarch64/mmu/user_memory.rs) 各自维护 PTE 编码和 TLB 刷新。引用表只同步共享帧元数据，进程地址空间的修改仍遵循当前内核的单核执行模型。

## 构建

在 Linux 或 WSL 安装 Bash、Make 和 Rust，然后运行以下命令。

```bash
rustup target add riscv64gc-unknown-none-elf loongarch64-unknown-none
make all
cargo test --locked --lib cow_refs
```

`kernel-rv` 与 `kernel-la` 是生成的内核产物。QEMU 执行用户态回归需要匹配的测试镜像。宿主单元测试可独立复现引用表空洞、容量耗尽、独占页就地升级及最后引用回收。工程从比赛代码的 `official-clean` 分支整理而来。

本次验证了两个目标的 ELF 构建，并通过 QEMU 执行跟踪确认两个内核均到达 Rust 入口。完整宿主测试共 51 项，包含使用较大栈数组的 VFS 用例，可用 `RUST_MIN_STACK=33554432 cargo test --locked --lib` 复现。

## 引用表验证与微基准

测试覆盖满表回绕、引用计数溢出、零容量和 5 万次混合操作。混合测试使用独立的定长数组作为参考模型，对照每次共享、释放和独占升级的结果。散列分布良好时查找通常只需少量探测。严重冲突或接近满载时，探测和删除仍可能遍历全表。

[宿主微基准](tools/cow_bench.rs)对连续 4 KiB 页逐一执行共享登记、子进程释放、父进程独占升级，输出每批 11 次测量的中位数。只计引用表操作，不含页表复制、缺页处理和 TLB 刷新。以下命令可在同一工具链下比较前后实现。

```bash
mkdir -p target
git show 2b8c9d6:source/core/mm/cow_refs.rs > target/cow_before.rs
sed 's|../source/core/mm/cow_refs.rs|cow_before.rs|' tools/cow_bench.rs > target/bench_before.rs
rustc -O --edition=2021 target/bench_before.rs -o target/before
rustc -O --edition=2021 tools/cow_bench.rs -o target/after
target/before && target/after
```
