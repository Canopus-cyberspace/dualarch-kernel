// Freestanding Linux ABI smoke process. No libc, dynamic loader or shell.
#if defined(__riscv)
#define REG(n) "a" #n
#define TRAP "ecall"
#elif defined(__loongarch__)
#define REG(n) "$a" #n
#define TRAP "syscall 0"
#endif

static long call(long number, long x, long y, long z) {
    register long a0 asm(REG(0)) = x;
    register long a1 asm(REG(1)) = y;
    register long a2 asm(REG(2)) = z;
    register long a3 asm(REG(3)) = 0;
    register long a7 asm(REG(7)) = number;
    asm volatile(TRAP : "+r"(a0) : "r"(a1), "r"(a2), "r"(a3), "r"(a7) : "memory");
    return a0;
}

#define print(s) call(64, 1, (long)(s), sizeof(s) - 1)

static char buffer[1024];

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
