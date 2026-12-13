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

[只读文件 `/proc/dualarch`](source/core/fs/vfs/proc.rs)提供 27 项计数，包括系统调用分派、负返回值、阻塞、fork 和 exec 请求、缓存命中与淘汰、设备错误、日志丢失及定时器中断。[计数器](source/core/metrics.rs)独立采样，分段读取时字段位置固定。数值可在两次读取之间变化，fork 和 exec 请求数也不代表最终成功次数。

## 物理内存分配

RISC-V 通过设备树获得可用区间，并限制在内核映射窗口内。LoongArch 在没有设备树的 QEMU 直接启动环境下，通过 [fw_cfg](source/arch/loongarch64/boot/fw_cfg.rs) 读取 `etc/memmap`，选择包含内核的 RAM 区间，在保留区之前停止。固件数据缺失或异常时报告内存未就绪。目前每次只管理一个连续区间。

[伙伴分配器](source/core/mm/buddy.rs)由两个架构共用，接管内核镜像之后的可用物理帧。它将描述符放在可用区前部，从剩余区域划分对齐的二次幂块。每页使用 12 字节描述符，按实际物理页号计算伙伴。非对齐区间的首尾可用页也参与分配。

- **分配与归还**。19 个阶对应 4 KiB 至 1 GiB 的块。位图查找非空链表，双向链表支持直接摘除伙伴。按需拆分、归还时逐阶合并，拒绝未对齐、越界和重复释放。分配单页无需扫描原来的 8192 个回收槽。
- **批量映射**。ELF 段、初始栈和预填充匿名映射每批最多取 32 页。内存碎片化时可以缩短批次。每个页表项安装成功后独立接管一个帧，提前退出会归还尚未提交的帧。共享帧只在最后一个引用释放时归还。
- **稀疏页表回收**。[共享遍历器](source/core/mm/user_tables.rs)在撤销映射前检查整个范围，跳过没有下级页表的空洞，再自底向上摘除空表。两种架构分别解码页表项并刷新本地 TLB。当前依赖单核独占修改页表，尚未实现跨核 TLB 同步。
- **内存核算**。`/proc/meminfo` 与 `sysinfo` 分别按 KiB 和字节报告分配器管理的总量和空闲量，均排除内核镜像及分配器元数据。`/proc/buddyinfo` 的第 k 列数据为空闲的 2^k 页块数，各列按块大小加权后等于空闲页数。当前只有一个物理内存区域。

宿主测试用一个独立页位图对照 5 万次混合操作，并验证 16384 页全部回收后能合并回原来的大块。用户态程序交替使用按需映射和预填充，检查归还后的清零、页间隔离和三种统计接口的一致性。另一个用例跨越 8 GiB 边界映射 3 个数据页，逐步撤销中间页、左分支和受保护的右分支，检查额外占用帧数从 7 依次降到 6、3、0。

## 用户页预取

`madvise` 的 `MADV_POPULATE_READ` 和 `MADV_POPULATE_WRITE` 通过[共享缺页处理路径](source/kernel/syscall_runtime/prefault.rs)检查 VMA 权限和实际页表权限，处理缺页后重新验证地址翻译。读预取保留写时复制关系，写预取提前拆分共享的私有页，不向用户地址写入测试数据。范围中出现错误会停止处理，之前成功调入的页可能保留。

[回归程序](tools/smoke/init.c)用 `mincore` 逐页核对驻留状态，也检查长度取整、只读页写预取失败、`MADV_DONTNEED` 之后的空洞和相邻数据。该测试覆盖匿名映射，文件映射的完整异常语义仍待验证。

## Fork 写时复制

- **页帧所有权。**[页描述符](source/core/mm/buddy.rs)在原有的对齐空隙内存放 16 位引用计数，结构大小仍为 12 字节。分配时引用数为 1，fork 为每个子映射增加一次引用，子映射安装失败时撤回。物理页号直接索引描述符，所有受管页都能登记共享关系。单帧最多支持 65535 个引用，溢出时拒绝新增引用。
- **写入缺页。**只有一个引用时，就地恢复该页的写权限。仍有共享者时，申请并复制新帧，更新页表并刷新 TLB，然后释放旧引用。最后一个映射退出时，旧帧才可以被回收。
- **架构边界。**[RISC-V](source/arch/riscv64/mmu/user_memory.rs) 和 [LoongArch64](source/arch/loongarch64/mmu/user_memory.rs) 各自维护 PTE 编码和 TLB 刷新。分配器锁保护引用计数和空闲链表，页表修改仍遵循当前内核的单核执行模型。
- **可观察性。**`/proc/dualarch` 中的 `frames_shared` 是当前至少有两个引用的页帧数量。`cow_retains` 累计成功登记的子映射引用，包含后续回滚的登记。`cow_copies` 只计写入时实际复制的页数。

## 系统调用栈与 exec 参数

`SyscallOutcome` 通过编译期断言限制在 256 字节以内。`execve` 和 `execveat` 需要的路径、参数和环境变量保存在[独占快照](source/core/syscall/exec_storage.rs)中。当前单核同步执行路径一次持有一份快照，重入返回 `EBUSY`。句柄释放时清空全部缓冲区，包括复制中断时写入的部分数据。原有容量为 64 项参数和 64 项环境变量，每项使用 512 字节缓冲区。

回归程序连续提交参数超限、无效环境指针和不存在的路径，核对 `E2BIG`、`EFAULT`、`ENOENT` 并确认下一次调用能复用快照。宿主测试不链接裸机入口，Cargo 默认给测试线程预留 32 MiB 栈空间，显式指定的 `RUST_MIN_STACK` 优先。

## 构建

在 Linux 或 WSL 安装 Bash、Make 和 Rust。以下命令生成 `kernel-rv` 与 `kernel-la`，并运行 77 项宿主测试。VFS 测试使用较大栈数组，内存紧张时可用 `CARGO_BUILD_JOBS=1 make all` 串行构建。

```bash
rustup target add riscv64gc-unknown-none-elf loongarch64-unknown-none
make all
cargo test --locked
```

[用户态回归脚本](tools/smoke/run.sh)还需要支持两种架构的 Clang、LLD、QEMU system、e2fsprogs 和 GNU coreutils。镜像在临时目录中创建，无需挂载磁盘或使用管理员权限。

```bash
make smoke
# 也可仅测试一种后端
bash tools/smoke/run.sh embedded
bash tools/smoke/run.sh virtio
# 同一内核分别用 640 和 704 MiB 启动，检查托管页数随内存增长
DUALARCH_SMOKE_SCALE=1 bash tools/smoke/run.sh virtio
```

用户态程序通过 `clone(SIGCHLD)` 创建子进程。子进程写入私有页、撤销另一个共享页并退出。父进程使用 `wait4` 核对退出码和原始数据，再写入独占页，最后检查可用页数恢复到创建映射之前的值。

测试使用单核 QEMU 和静态用户程序，覆盖从引导到用户态文件读取的路径。完整应用兼容性、并发压力与真机运行仍需单独验证。工程从比赛代码的 `official-clean` 分支整理而来。

## 写时复制验证与微基准

[宿主测试](source/core/mm/buddy/cow_tests.rs)覆盖 16384 页同时共享、计数溢出、错误地址、复用和最后一个引用的回收。随机测试用独立数组对照 5 万次操作后的独占状态、共享帧数和空闲量。

[宿主微基准](tools/cow_bench.rs)直接编译内核分配器，在宿主进程中提供页对齐内存。计时范围包括登记共享、子进程释放和父进程独占检查，报告 11 批耗时的中位数。以下命令可复现旧版散列表和新版页描述符的测量。两者都不计入页表遍历、调度、缺页和 TLB 刷新开销，结果不能直接推算为完整 fork 提速比。

```bash
mkdir -p target
git show 23b22f4:source/core/mm/cow_refs.rs > target/cow_before.rs
git show 23b22f4:tools/cow_bench.rs | sed 's|../source/core/mm/cow_refs.rs|cow_before.rs|' > target/bench_before.rs
rustc -O --edition=2021 target/bench_before.rs -o target/before
rustc -O --edition=2021 tools/cow_bench.rs -o target/after
target/before && target/after
```
