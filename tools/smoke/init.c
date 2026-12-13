// Freestanding Linux ABI smoke process. No libc, dynamic loader or shell.
#if defined(__riscv)
#define REG(n) "a" #n
#define TRAP "ecall"
#elif defined(__loongarch__)
#define REG(n) "$a" #n
#define TRAP "syscall 0"
#endif

static long call6(long number, long x, long y, long z, long flags, long fd, long offset) {
    register long a0 asm(REG(0)) = x;
    register long a1 asm(REG(1)) = y;
    register long a2 asm(REG(2)) = z;
    register long a3 asm(REG(3)) = flags;
    register long a4 asm(REG(4)) = fd;
    register long a5 asm(REG(5)) = offset;
    register long a7 asm(REG(7)) = number;
    asm volatile(TRAP : "+r"(a0) : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a5), "r"(a7) : "memory");
    return a0;
}

static long call(long number, long x, long y, long z) {
    return call6(number, x, y, z, 0, 0, 0);
}

#define print(s) call(64, 1, (long)(s), sizeof(s) - 1)

static char buffer[2048];
static volatile unsigned char bss[17 * 4096];

static int contains(long length, const char *text) {
    for (long i = 0; i < length; i++) {
        long j = 0;
        while (text[j] && i + j < length && buffer[i + j] == text[j]) j++;
        if (!text[j]) return 1;
    }
    return 0;
}

#define check(condition, name) do { \
    if (!(condition)) { print("dualarch: FAIL " name "\n"); call(93, 1, 0, 0); __builtin_unreachable(); } \
} while (0)

static long metric(long length, const char *key) {
    for (long i = 0; i < length; i++) {
        if (i && buffer[i - 1] != '\n') continue;
        long j = 0;
        while (key[j] && i + j < length && buffer[i + j] == key[j]) j++;
        if (key[j] || i + j >= length || buffer[i + j] != ' ') continue;
        i += j;
        while (i < length && buffer[i] == ' ') i++;
        if (i == length || buffer[i] < '0' || buffer[i] > '9') return -1;
        long result = 0;
        while (i < length && buffer[i] >= '0' && buffer[i] <= '9')
            result = result * 10 + buffer[i++] - '0';
        return result;
    }
    return -1;
}

static long read_text(const char *path) {
    long fd = call(56, -100, (long)path, 0);
    check(fd >= 0, "open memory info");
    long n = call(63, fd, (long)buffer, sizeof(buffer));
    check(n > 0 && n < (long)sizeof(buffer), "memory info size");
    check(call(57, fd, 0, 0) == 0, "close memory info");
    return n;
}

static void check_memory_stats(long frames, long free_pages) {
    unsigned long info[16];
    check(call(179, (long)info, 0, 0) == 0, "sysinfo");
    check(info[4] == (unsigned long)frames * 4096, "sysinfo total");
    check(info[5] == (unsigned long)free_pages * 4096, "sysinfo free");
    check((unsigned)info[13] == 1, "sysinfo unit");

    long n = read_text("/proc/meminfo");
    check(metric(n, "MemTotal:") == frames * 4, "meminfo total");
    check(metric(n, "MemFree:") == free_pages * 4, "meminfo free");

    n = read_text("/proc/buddyinfo");
    const char prefix[] = "Node 0, zone   Normal";
    check(contains(n, prefix), "buddy zone");
    long i = sizeof(prefix) - 1, counted = 0;
    for (long order = 0; order < 19; order++) {
        while (i < n && buffer[i] == ' ') i++;
        check(i < n && buffer[i] >= '0' && buffer[i] <= '9', "buddy order");
        long count = 0;
        while (i < n && buffer[i] >= '0' && buffer[i] <= '9')
            count = count * 10 + buffer[i++] - '0';
        counted += count << order;
    }
    check(counted == free_pages, "sum of buddy lists");
}

static unsigned long free_frames(void) {
    // sysinfo samples RAM before its copy_to_user. Break stack COW on both
    // ends first, even if the child runs before the parent writes its status.
    volatile unsigned long info[16];
    info[0] = info[15] = 0;
    check(call(179, (long)info, 0, 0) == 0, "sysinfo during unmap");
    return info[5] / 4096;
}

static void check_sparse_unmap(void) {
    // Two new root entries on either side of 8 GiB, each with two tables.
    const long boundary = 8L << 30;
    const long base = boundary - 2 * 4096;
    const unsigned long before = free_frames();
    long addr = call6(222, base, 3 * 4096, 3, 0x108022, -1, 0);
    check(addr == base, "fixed populate across root entries");
    volatile unsigned char *pages = (volatile unsigned char *)addr;
    pages[0] = 17;
    pages[8192] = 29;
    check(free_frames() + 7 == before, "three leaves and four page tables");
    check(call(215, base + 4096, 4096, 0) == 0, "punch middle page");
    check(free_frames() + 6 == before, "retain populated tables");
    check(pages[0] == 17 && pages[8192] == 29, "neighbors after partial unmap");
    check(call(215, base, 4096, 0) == 0, "drop left branch");
    check(free_frames() + 3 == before, "reclaim empty left tables");
    check(pages[8192] == 29, "right branch still present");
    check(call(226, boundary, 4096, 0) == 0, "protect last page");
    check(call(215, base, 3 * 4096, 0) == 0, "unmap hole and protected leaf");
    check(free_frames() == before, "no leaked page tables");
}

static void check_exec_errors(void) {
    const char *missing = "/missing-exec";
    const char *args[66];
    for (int i = 0; i < 65; i++) args[i] = "x";
    args[65] = 0;
    check(call(221, (long)missing, (long)args, 0) == -7, "exec argv limit");
    args[64] = 0;
    check(call(221, (long)missing, (long)args, -1) == -14, "exec invalid envp");
    check(call(221, (long)missing, (long)args, 0) == -2, "exec 64 args then ENOENT");
    check(call(221, (long)missing, 0, 0) == -2, "exec snapshot reuse");
    print("dualarch: exec errors PASS\n");
}

static void check_prefault(void) {
    const unsigned long before = free_frames();
    const long len = 5 * 4096;
    long addr = call6(222, 0, len, 3, 0x22, -1, 0);
    check(addr > 0, "prefault mapping");
    volatile unsigned char *data = (volatile unsigned char *)addr;
    unsigned char resident[5] = {0};
    data[4096] = 91;
    check(call(232, addr, len, (long)resident) == 0, "initial mincore");
    check(!resident[0] && resident[1] && !resident[2] && !resident[3] && !resident[4],
          "initial sparse pages");
    check(call(233, addr, 8193, 22) == 0, "populate read rounded range");
    check(call(232, addr, len, (long)resident) == 0, "mincore after read");
    check(resident[0] && resident[1] && resident[2] && !resident[3] && !resident[4],
          "only requested pages prefaulted");
    check(data[4096] == 91 && data[8192] == 0, "prefault preserves content");
    check(call(226, addr + 12288, 4096, 1) == 0, "make read-only");
    check(call(233, addr + 12288, 4096, 23) == -22, "reject read-only write");
    check(call(232, addr, len, (long)resident) == 0 && !resident[3],
          "permission failure leaves hole");
    check(call(233, addr + 12288, 4096, 22) == 0, "populate read-only");
    check(call(233, addr + 16384, 4096, 23) == 0, "populate writable");
    check(call(232, addr, len, (long)resident) == 0 && resident[3] && resident[4],
          "read and write residency");
    check(call(233, addr, 4096, 4) == 0, "discard first page");
    check(call(232, addr, len, (long)resident) == 0 && !resident[0] && resident[1],
          "discard preserves neighbor");
    check(call(215, addr, len, 0) == 0, "unmap populated range");
    check(call(233, addr, 4096, 22) == -12, "unmapped populate");
    check(free_frames() == before, "prefault frame balance");
    print("dualarch: prefault PASS\n");
}

static void check_fork_cow(void) {
    const unsigned long before = free_frames();
    const long len = 3 * 4096;
    long addr = call6(222, 0, len, 3, 0x8022, -1, 0);
    check(addr > 0, "fork mapping");
    volatile unsigned char *data = (volatile unsigned char *)addr;
    data[0] = 13;
    data[4096] = 19;
    data[8192] = 23;
    long pid = call6(220, 17, 0, 0, 0, 0, 0); // clone(SIGCHLD)
    check(pid >= 0, "fork");
    if (pid == 0) {
        check(data[0] == 13 && data[4096] == 19, "child inherited pages");
        unsigned long shared = free_frames();
        check(call(233, addr, 4096, 22) == 0, "prefault shared read");
        check(free_frames() == shared, "read keeps COW");
        check(call(233, addr, 4096, 23) == 0, "write breaks COW");
        check(free_frames() + 1 == shared && data[0] == 13, "prefault private copy");
        data[0] = 43;
        check(free_frames() + 1 == shared, "no second copy");
        check(data[0] == 43, "child private page");
        check(call(215, addr + 4096, 4096, 0) == 0, "child unmap shared page");
        call(93, 37, 0, 0);
        __builtin_unreachable();
    }
    int status = 0;
    check(call(260, pid, (long)&status, 0) == pid, "wait4 child");
    check(status == (37 << 8), "child exit status");
    check(data[0] == 13 && data[4096] == 19 && data[8192] == 23, "parent isolation");
    unsigned long unique = free_frames();
    data[0] = 47;
    data[4096] = 53;
    data[8192] = 59;
    check(free_frames() == unique, "sole owner upgrades in place");
    check(call(215, addr, len, 0) == 0, "unmap after wait4");
    check(free_frames() == before, "fork frame balance");
    print("dualarch: fork COW PASS\n");
}

static void check_memory(void) {
    for (long i = 0; i < 17; i++) {
        check(bss[i * 4096] == 0, "zero-filled ELF pages");
        bss[i * 4096] = (unsigned char)(i + 1);
    }
    for (int round = 0; round < 3; round++) {
        // mmap: private anonymous, alternate demand paging and MAP_POPULATE.
        long len = 64 * 4096;
        long addr = call6(222, 0, len, 3, 0x22 | (round == 1 ? 0x8000 : 0), -1, 0);
        check(addr > 0 && addr % 4096 == 0, "anonymous mmap");
        volatile unsigned char *pages = (volatile unsigned char *)addr;
        for (long i = 0; i < 64; i++) {
            check(pages[i * 4096] == 0, "reused page not zeroed");
            pages[i * 4096] = (unsigned char)(i + 1);
        }
        for (long i = 0; i < 64; i++)
            check(pages[i * 4096] == i + 1, "aliased anonymous frames");
        check(call(215, addr, len, 0) == 0, "munmap");
    }
    for (long i = 0; i < 17; i++)
        check(bss[i * 4096] == i + 1, "ELF page lifetime");
}

void _start(void) {
    print("dualarch: userspace init\n");
    long size = call(116, 10, 0, 0); // syslog SIZE_BUFFER
    check(size == 4096, "log capacity");
    long n = call(116, 3, (long)buffer, sizeof(buffer));
    check(contains(n, "rootfs: "), "log history");
    call(64, 1, (long)buffer, n);
    check(call(116, 9, 0, 0) == n, "non-consuming read");
    check(call(116, 2, (long)buffer, 5) == 5, "short log read");
    check(call(116, 9, 0, 0) == n - 5, "log cursor");
    check(call(116, 4, (long)buffer, sizeof(buffer)) == n, "read-clear");
    check(call(116, 3, (long)buffer, sizeof(buffer)) == 0, "history cleared");
    check(call(116, 9, 0, 0) == n - 5, "independent stream");

    check_memory();
    check_sparse_unmap();
    check_exec_errors();
    check_prefault();
    check_fork_cow();
    long fd = call(56, -100, (long)"/proc/dualarch", 0); // openat
    check(fd >= 0, "open stats");
    long total = 0;
    do {
        check(total + 37 <= (long)sizeof(buffer), "stats too long");
        n = call(63, fd, (long)(buffer + total), 37);
        check(n >= 0 && n <= 37, "short stats read");
        total += n;
    } while (n);
    check(call(57, fd, 0, 0) == 0, "close");
    check(contains(total, "syscalls ") && contains(total, "cache_fills ") &&
          contains(total, "timer_interrupts "), "stats contents");
    call(64, 1, (long)buffer, total);
    check(metric(total, "frames_released") >= 192, "unmap releases");
    check(metric(total, "buddy_batches") > 0, "ELF batch allocation");
    check(metric(total, "buddy_merges") > 0, "physical frame coalescing");
    check(metric(total, "buddy_invalid_frees") == 0, "invalid frame release");
    check(metric(total, "buddy_failures") == 0, "frame exhaustion");
    check(metric(total, "frames_shared") == 0, "no references retained after wait");
    check(metric(total, "cow_retains") >= 3, "fork registered shared frames");
    check(metric(total, "cow_copies") > 0, "child write triggered COW");
    check_memory_stats(metric(total, "frames_total"), metric(total, "frames_free"));
    fd = call(56, -100, (long)"/probe", 0);
    check(fd >= 0, "open ext4 file");
    n = call(63, fd, (long)buffer, sizeof(buffer));
    check(n == 10 && contains(n, "ext4-data\n"), "ext4 file read");
    check(call(57, fd, 0, 0) == 0, "close probe");
    fd = call(56, -100, (long)"/proc/self/fdinfo/1", 0);
    check(fd >= 0, "open fdinfo");
    n = call(63, fd, (long)buffer, sizeof(buffer));
    check(contains(n, "pos:"), "fdinfo read");
    check(call(57, fd, 0, 0) == 0, "close fdinfo");
    print("dualarch: smoke PASS\n");
    call(93, 0, 0, 0);
    __builtin_unreachable();
}
