# DualArch Kernel

团队开发的 Rust `no_std` 教学内核，适配 RISC-V64 和 LoongArch64。内核包含双架构启动、异常处理、用户态 ELF 加载、调度、地址空间和写时复制，也包括 VFS、VirtIO 块设备与 Linux ABI 系统调用。

## 从根文件系统到用户态

`make smoke` 用同一份 [C 程序](tools/smoke/init.c)为两种架构构建静态 ELF，生成临时 ext4 镜像，然后在 QEMU 内启动四次。每次由用户态程序读取启动日志、分段读取内核统计、检查普通文件和文件描述符信息。脚本同时核对串口中的启动来源和用户态成功标记。

| 目标 | 内嵌 ext4 | 外接 ext4 |
| --- | --- | --- |
| RISC-V64 | 只读内存盘 | VirtIO MMIO |
| LoongArch64 | 只读内存盘 | VirtIO PCI |

- **默认启动**保留平台块设备和启动参数。未指定初始程序时，[启动发现器](source/kernel/exec/discovery.rs)优先沿用原脚本规则，再检查根目录的静态 `/init` 是否可执行且符合目标架构。
- **无盘启动**在构建时设置 `DUALARCH_ROOTFS` 为可信 ext4 镜像的绝对路径。[内存盘](source/core/ramdisk.rs)按 512 字节扇区提供只读数据，检查地址溢出和越界，复用原有 ext4、VFS 和 ELF 加载路径，直接执行 `/init`。镜像内容会随内核一起分发，取消该环境变量后重新构建即可使用平台设备。
- **缓存淘汰**采用 [CLOCK](source/core/block.rs) 策略。首次读入的扇区处于冷态，命中后获得一次保留机会。设备返回的请求和状态校验通过后才推进替换指针，读取失败不会驱逐已有数据。

## 运行时诊断

[内核日志](source/core/klog.rs)使用 4096 字节环形缓冲区，记录启动、根文件系统来源和块设备读取失败。两个系统调用入口共用同一套 [syslog 处理逻辑](source/core/syscall/system.rs)。

| 操作 | 行为 |
| --- | --- |
| READ (2) | 从最早未读字节开始消费，复制全部成功后推进游标 |
| READ_ALL (3) | 获取最近的历史字节，不改变消费进度 |
| READ_CLEAR (4)、CLEAR (5) | 清除历史可见范围，保留独立的流式读取游标 |
| SIZE_UNREAD (9)、SIZE_BUFFER (10) | 查询未读字节数和总容量 |

只有操作 3 和 10 对普通调用者开放，其余操作要求 `CAP_SYSLOG`。这是 Linux 接口的子集。空流读取和锁竞争返回 `EAGAIN`，中断重入时放弃本次日志写入并计数。缓冲区按字节覆盖，截断时可能只保留一条消息的后半部分。

[只读文件 `/proc/dualarch`](source/core/fs/vfs/proc.rs)提供 24 项计数，包括系统调用分派、负返回值、阻塞、fork 和 exec 请求、缓存命中与淘汰、设备错误、日志丢失及定时器中断。[计数器](source/core/metrics.rs)独立采样，分段读取时字段位置固定。数值可在两次读取之间变化，fork 和 exec 请求数也不代表最终成功次数。

## 物理内存分配

[伙伴分配器](source/core/mm/buddy.rs)由两个架构共用，接管内核镜像之后的可用物理帧。它将描述符放在可用区前部，从剩余区域划分对齐的二次幂块。每页使用 12 字节描述符，按实际物理页号计算伙伴。非对齐区间的首尾可用页也参与分配。

- **分配与归还**。19 个阶对应 4 KiB 至 1 GiB 的块。位图查找非空链表，双向链表支持直接摘除伙伴。按需拆分、归还时逐阶合并，拒绝未对齐、越界和重复释放。分配单页无需扫描原来的 8192 个回收槽。
- **批量映射**。ELF 段、初始栈和预填充匿名映射每批最多取 32 页。内存碎片化时可以缩短批次。每个页表项安装成功后独立接管一个帧，提前退出会归还尚未提交的帧。写时复制仍由专门的引用表决定最后一次归还。
- **稀疏页表回收**。[共享遍历器](source/core/mm/user_tables.rs)在撤销映射前检查整个范围，跳过没有下级页表的空洞，再自底向上摘除空表。两种架构分别解码页表项并刷新本地 TLB。当前依赖单核独占修改页表，尚未实现跨核 TLB 同步。
- **内存核算**。`/proc/meminfo` 与 `sysinfo` 分别按 KiB 和字节报告分配器管理的总量和空闲量，均排除内核镜像及分配器元数据。`/proc/buddyinfo` 的第 k 列数据为空闲的 2^k 页块数，各列按块大小加权后等于空闲页数。当前只有一个物理内存区域。

宿主测试用一个独立页位图对照 5 万次混合操作，并验证 16384 页全部回收后能合并回原来的大块。用户态程序交替使用按需映射和预填充，检查归还后的清零、页间隔离和三种统计接口的一致性。另一个用例跨越 8 GiB 边界映射 3 个数据页，逐步撤销中间页、左分支和受保护的右分支，检查额外占用帧数从 7 依次降到 6、3、0。

## Fork 写时复制

- **共用的帧规则。**[COW 引用表](source/core/mm/cow_refs.rs)以物理页帧地址登记共享关系。首次共享同时计入父页和子页，继续 fork 增加同一条记录。按页帧号散列到 8192 个固定槽，冲突时线性探测。最后一个引用移除时，仅将探测路径经过空洞的记录前移，保持后续查找可达。整个过程不申请堆内存。
- **写入缺页。**只有一个引用时，就地恢复该页的写权限。仍有共享者时，申请并复制新帧，更新页表并刷新 TLB，然后释放旧引用。最后一个映射退出时，旧帧才可以被回收。
- **架构边界。**[RISC-V](source/arch/riscv64/mmu/user_memory.rs) 和 [LoongArch64](source/arch/loongarch64/mmu/user_memory.rs) 各自维护 PTE 编码和 TLB 刷新。引用表只同步共享帧元数据，进程地址空间的修改仍遵循当前内核的单核执行模型。

## 构建

在 Linux 或 WSL 安装 Bash、Make 和 Rust。以下命令生成 `kernel-rv` 与 `kernel-la`，并运行 69 项宿主测试。VFS 测试使用较大栈数组，内存紧张时可用 `CARGO_BUILD_JOBS=1 make all` 串行构建。

```bash
rustup target add riscv64gc-unknown-none-elf loongarch64-unknown-none
make all
RUST_MIN_STACK=33554432 cargo test --locked --lib
```

[用户态回归脚本](tools/smoke/run.sh)还需要支持两种架构的 Clang、LLD、QEMU system、e2fsprogs 和 GNU coreutils。已在 WSL 下通过四组启动测试。镜像在临时目录中创建，无需挂载磁盘或使用管理员权限。

```bash
make smoke
# 也可仅测试一种后端
bash tools/smoke/run.sh embedded
bash tools/smoke/run.sh virtio
```

测试使用单核 QEMU 和静态用户程序，覆盖从引导到用户态文件读取的路径。完整应用兼容性、并发压力与真机运行仍需单独验证。工程从比赛代码的 `official-clean` 分支整理而来。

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
