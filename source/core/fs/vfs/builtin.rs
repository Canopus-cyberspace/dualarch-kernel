use super::*;

// BuiltinNode 列出VFS的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BuiltinNode {
    ProcDir,
    ProcMounts,
    ProcMeminfo,
    ProcCpuinfo,
    ProcBuddyinfo,
    ProcDualarch,
    ProcUptime,
    ProcStat,
    ProcLoadavg,
    ProcVersion,
    ProcFilesystems,
    ProcNetDir,
    ProcNetDev,
    ProcNetRoute,
    ProcNetTcp,
    ProcNetUdp,
    ProcNetRaw,
    ProcNetIfInet6,
    ProcNetTcp6,
    ProcNetUdp6,
    ProcNetRaw6,
    ProcNetUnix,
    ProcNetSnmp,
    ProcNetNetstat,
    ProcNetSockstat,
    ProcNetSockstat6,
    ProcNetProtocols,
    ProcSelfDir,
    ProcSelfStatus,
    ProcSelfStat,
    ProcSelfLimits,
    ProcSelfStatm,
    ProcSelfMaps,
    ProcSelfMounts,
    ProcSelfMountinfo,
    ProcSelfCmdline,
    ProcSelfFdDir,
    ProcSelfFdinfoDir,
    ProcPidDir,
    ProcPidStatus,
    ProcPidStat,
    ProcPidLimits,
    ProcPidStatm,
    ProcPidMaps,
    ProcPidMounts,
    ProcPidMountinfo,
    ProcPidCmdline,
    ProcPidFdDir,
    ProcPidFdinfoDir,
    ProcSysDir,
    ProcSysFsDir,
    ProcSysFsMqueueDir,
    ProcSysFsMqueueQueuesMax,
    ProcSysFsMqueueMsgMax,
    ProcSysFsMqueueMsgsizeMax,
    ProcSysKernelDir,
    ProcSysKernelOstype,
    ProcSysKernelOsrelease,
    ProcSysKernelVersion,
    ProcSysKernelHostname,
    ProcSysKernelDomainname,
    ProcSysKernelPidMax,
    ProcSysKernelThreadsMax,
    ProcSysKernelRandomizeVaSpace,
    ProcSysKernelPanic,
    ProcSysKernelNgroupsMax,
    ProcSysKernelCapLastCap,
    ProcSysVmDir,
    ProcSysVmOvercommitMemory,
    ProcSysVmMaxMapCount,
    ProcSysVmMmapMinAddr,
    ProcSysVmSwappiness,
    ProcSysVmDirtyBackgroundRatio,
    ProcSysVmDirtyRatio,
    ProcSysNetDir,
    ProcSysNetCoreDir,
    ProcSysNetIpv4Dir,
    ProcSysNetIpv6Dir,
    ProcSysNetIpv6ConfDir,
    ProcSysNetIpv6ConfAllDir,
    ProcSysNetIpv6ConfDefaultDir,
    ProcSysNetCoreSomaxconn,
    ProcSysNetCoreRmemDefault,
    ProcSysNetCoreRmemMax,
    ProcSysNetCoreWmemDefault,
    ProcSysNetCoreWmemMax,
    ProcSysNetCoreNetdevMaxBacklog,
    ProcSysNetIpv4IpForward,
    ProcSysNetIpv4IpLocalPortRange,
    ProcSysNetIpv4TcpSyncookies,
    ProcSysNetIpv4TcpFinTimeout,
    ProcSysNetIpv4TcpKeepaliveTime,
    ProcSysNetIpv4TcpKeepaliveIntvl,
    ProcSysNetIpv4TcpKeepaliveProbes,
    ProcSysNetIpv4TcpSynRetries,
    ProcSysNetIpv4TcpSynackRetries,
    ProcSysNetIpv4TcpRetries1,
    ProcSysNetIpv4TcpRetries2,
    ProcSysNetIpv4TcpCongestionControl,
    ProcSysNetIpv6ConfAllDisableIpv6,
    ProcSysNetIpv6ConfAllForwarding,
    ProcSysNetIpv6ConfDefaultDisableIpv6,
    ProcSysNetIpv6ConfDefaultForwarding,
    DevDir,
    DevNull,
    DevZero,
    DevTty,
    DevConsole,
    DevUrandom,
    DevShm,
    DevFdLink,
    DevStdinLink,
    DevStdoutLink,
    DevStderrLink,
    DevMisc,
    DevRtc,
    TmpDir,
    VarDir,
    VarTmpDir,
    RunDir,
}

// 集中实现 BuiltinNode 的方法，确保字段不变量只在类型内部被维护。
impl BuiltinNode {
    // 构造 from path 对应值，并在入口处建立字段之间的不变量。
    pub(super) fn from_path(path: &[u8]) -> Option<Self> {
        match path {
            b"/proc" => Some(Self::ProcDir),
            b"/proc/mounts" => Some(Self::ProcMounts),
            b"/proc/meminfo" => Some(Self::ProcMeminfo),
            b"/proc/cpuinfo" => Some(Self::ProcCpuinfo),
            b"/proc/buddyinfo" => Some(Self::ProcBuddyinfo),
            b"/proc/dualarch" => Some(Self::ProcDualarch),
            b"/proc/uptime" => Some(Self::ProcUptime),
            b"/proc/stat" => Some(Self::ProcStat),
            b"/proc/loadavg" => Some(Self::ProcLoadavg),
            b"/proc/version" => Some(Self::ProcVersion),
            b"/proc/filesystems" => Some(Self::ProcFilesystems),
            b"/proc/net" => Some(Self::ProcNetDir),
            b"/proc/net/dev" => Some(Self::ProcNetDev),
            b"/proc/net/route" => Some(Self::ProcNetRoute),
            b"/proc/net/tcp" => Some(Self::ProcNetTcp),
            b"/proc/net/udp" => Some(Self::ProcNetUdp),
            b"/proc/net/raw" => Some(Self::ProcNetRaw),
            b"/proc/net/if_inet6" => Some(Self::ProcNetIfInet6),
            b"/proc/net/tcp6" => Some(Self::ProcNetTcp6),
            b"/proc/net/udp6" => Some(Self::ProcNetUdp6),
            b"/proc/net/raw6" => Some(Self::ProcNetRaw6),
            b"/proc/net/unix" => Some(Self::ProcNetUnix),
            b"/proc/net/snmp" => Some(Self::ProcNetSnmp),
            b"/proc/net/netstat" => Some(Self::ProcNetNetstat),
            b"/proc/net/sockstat" => Some(Self::ProcNetSockstat),
            b"/proc/net/sockstat6" => Some(Self::ProcNetSockstat6),
            b"/proc/net/protocols" => Some(Self::ProcNetProtocols),
            b"/proc/self" => Some(Self::ProcSelfDir),
            b"/proc/self/status" => Some(Self::ProcSelfStatus),
            b"/proc/self/stat" => Some(Self::ProcSelfStat),
            b"/proc/self/limits" => Some(Self::ProcSelfLimits),
            b"/proc/self/statm" => Some(Self::ProcSelfStatm),
            b"/proc/self/maps" => Some(Self::ProcSelfMaps),
            b"/proc/self/mounts" => Some(Self::ProcSelfMounts),
            b"/proc/self/mountinfo" => Some(Self::ProcSelfMountinfo),
            b"/proc/self/cmdline" => Some(Self::ProcSelfCmdline),
            b"/proc/self/fd" => Some(Self::ProcSelfFdDir),
            b"/proc/self/fdinfo" => Some(Self::ProcSelfFdinfoDir),
            b"/proc/sys" => Some(Self::ProcSysDir),
            b"/proc/sys/fs" => Some(Self::ProcSysFsDir),
            b"/proc/sys/fs/mqueue" => Some(Self::ProcSysFsMqueueDir),
            b"/proc/sys/fs/mqueue/queues_max" => Some(Self::ProcSysFsMqueueQueuesMax),
            b"/proc/sys/fs/mqueue/msg_max" => Some(Self::ProcSysFsMqueueMsgMax),
            b"/proc/sys/fs/mqueue/msgsize_max" => Some(Self::ProcSysFsMqueueMsgsizeMax),
            b"/proc/sys/kernel" => Some(Self::ProcSysKernelDir),
            b"/proc/sys/kernel/ostype" => Some(Self::ProcSysKernelOstype),
            b"/proc/sys/kernel/osrelease" => Some(Self::ProcSysKernelOsrelease),
            b"/proc/sys/kernel/version" => Some(Self::ProcSysKernelVersion),
            b"/proc/sys/kernel/hostname" => Some(Self::ProcSysKernelHostname),
            b"/proc/sys/kernel/domainname" => Some(Self::ProcSysKernelDomainname),
            b"/proc/sys/kernel/pid_max" => Some(Self::ProcSysKernelPidMax),
            b"/proc/sys/kernel/threads-max" => Some(Self::ProcSysKernelThreadsMax),
            b"/proc/sys/kernel/randomize_va_space" => Some(Self::ProcSysKernelRandomizeVaSpace),
            b"/proc/sys/kernel/panic" => Some(Self::ProcSysKernelPanic),
            b"/proc/sys/kernel/ngroups_max" => Some(Self::ProcSysKernelNgroupsMax),
            b"/proc/sys/kernel/cap_last_cap" => Some(Self::ProcSysKernelCapLastCap),
            b"/proc/sys/vm" => Some(Self::ProcSysVmDir),
            b"/proc/sys/vm/overcommit_memory" => Some(Self::ProcSysVmOvercommitMemory),
            b"/proc/sys/vm/max_map_count" => Some(Self::ProcSysVmMaxMapCount),
            b"/proc/sys/vm/mmap_min_addr" => Some(Self::ProcSysVmMmapMinAddr),
            b"/proc/sys/vm/swappiness" => Some(Self::ProcSysVmSwappiness),
            b"/proc/sys/vm/dirty_background_ratio" => Some(Self::ProcSysVmDirtyBackgroundRatio),
            b"/proc/sys/vm/dirty_ratio" => Some(Self::ProcSysVmDirtyRatio),
            b"/proc/sys/net" => Some(Self::ProcSysNetDir),
            b"/proc/sys/net/core" => Some(Self::ProcSysNetCoreDir),
            b"/proc/sys/net/core/somaxconn" => Some(Self::ProcSysNetCoreSomaxconn),
            b"/proc/sys/net/core/rmem_default" => Some(Self::ProcSysNetCoreRmemDefault),
            b"/proc/sys/net/core/rmem_max" => Some(Self::ProcSysNetCoreRmemMax),
            b"/proc/sys/net/core/wmem_default" => Some(Self::ProcSysNetCoreWmemDefault),
            b"/proc/sys/net/core/wmem_max" => Some(Self::ProcSysNetCoreWmemMax),
            b"/proc/sys/net/core/netdev_max_backlog" => Some(Self::ProcSysNetCoreNetdevMaxBacklog),
            b"/proc/sys/net/ipv4" => Some(Self::ProcSysNetIpv4Dir),
            b"/proc/sys/net/ipv4/ip_forward" => Some(Self::ProcSysNetIpv4IpForward),
            b"/proc/sys/net/ipv4/ip_local_port_range" => Some(Self::ProcSysNetIpv4IpLocalPortRange),
            b"/proc/sys/net/ipv4/tcp_syncookies" => Some(Self::ProcSysNetIpv4TcpSyncookies),
            b"/proc/sys/net/ipv4/tcp_fin_timeout" => Some(Self::ProcSysNetIpv4TcpFinTimeout),
            b"/proc/sys/net/ipv4/tcp_keepalive_time" => Some(Self::ProcSysNetIpv4TcpKeepaliveTime),
            b"/proc/sys/net/ipv4/tcp_keepalive_intvl" => {
                Some(Self::ProcSysNetIpv4TcpKeepaliveIntvl)
            }
            b"/proc/sys/net/ipv4/tcp_keepalive_probes" => {
                Some(Self::ProcSysNetIpv4TcpKeepaliveProbes)
            }
            b"/proc/sys/net/ipv4/tcp_syn_retries" => Some(Self::ProcSysNetIpv4TcpSynRetries),
            b"/proc/sys/net/ipv4/tcp_synack_retries" => Some(Self::ProcSysNetIpv4TcpSynackRetries),
            b"/proc/sys/net/ipv4/tcp_retries1" => Some(Self::ProcSysNetIpv4TcpRetries1),
            b"/proc/sys/net/ipv4/tcp_retries2" => Some(Self::ProcSysNetIpv4TcpRetries2),
            b"/proc/sys/net/ipv4/tcp_congestion_control" => {
                Some(Self::ProcSysNetIpv4TcpCongestionControl)
            }
            b"/proc/sys/net/ipv6" => Some(Self::ProcSysNetIpv6Dir),
            b"/proc/sys/net/ipv6/conf" => Some(Self::ProcSysNetIpv6ConfDir),
            b"/proc/sys/net/ipv6/conf/all" => Some(Self::ProcSysNetIpv6ConfAllDir),
            b"/proc/sys/net/ipv6/conf/all/disable_ipv6" => {
                Some(Self::ProcSysNetIpv6ConfAllDisableIpv6)
            }
            b"/proc/sys/net/ipv6/conf/all/forwarding" => {
                Some(Self::ProcSysNetIpv6ConfAllForwarding)
            }
            b"/proc/sys/net/ipv6/conf/default" => Some(Self::ProcSysNetIpv6ConfDefaultDir),
            b"/proc/sys/net/ipv6/conf/default/disable_ipv6" => {
                Some(Self::ProcSysNetIpv6ConfDefaultDisableIpv6)
            }
            b"/proc/sys/net/ipv6/conf/default/forwarding" => {
                Some(Self::ProcSysNetIpv6ConfDefaultForwarding)
            }
            b"/dev" => Some(Self::DevDir),
            b"/dev/null" => Some(Self::DevNull),
            b"/dev/zero" => Some(Self::DevZero),
            b"/dev/tty" => Some(Self::DevTty),
            b"/dev/console" => Some(Self::DevConsole),
            b"/dev/urandom" => Some(Self::DevUrandom),
            b"/dev/shm" => Some(Self::DevShm),
            b"/dev/fd" => Some(Self::DevFdLink),
            b"/dev/stdin" => Some(Self::DevStdinLink),
            b"/dev/stdout" => Some(Self::DevStdoutLink),
            b"/dev/stderr" => Some(Self::DevStderrLink),
            b"/dev/misc" => Some(Self::DevMisc),
            b"/dev/misc/rtc" => Some(Self::DevRtc),
            b"/tmp" => Some(Self::TmpDir),
            b"/var" => Some(Self::VarDir),
            b"/var/tmp" => Some(Self::VarTmpDir),
            b"/run" => Some(Self::RunDir),
            _ if live_pid_path_matches(path, b"") => Some(Self::ProcPidDir),
            _ if live_pid_path_matches(path, b"/status") => Some(Self::ProcPidStatus),
            _ if live_pid_path_matches(path, b"/stat") => Some(Self::ProcPidStat),
            _ if live_pid_path_matches(path, b"/limits") => Some(Self::ProcPidLimits),
            _ if live_pid_path_matches(path, b"/statm") => Some(Self::ProcPidStatm),
            _ if live_pid_path_matches(path, b"/maps") => Some(Self::ProcPidMaps),
            _ if live_pid_path_matches(path, b"/mounts") => Some(Self::ProcPidMounts),
            _ if live_pid_path_matches(path, b"/mountinfo") => Some(Self::ProcPidMountinfo),
            _ if live_pid_path_matches(path, b"/cmdline") => Some(Self::ProcPidCmdline),
            _ if live_pid_path_matches(path, b"/fd") => Some(Self::ProcPidFdDir),
            _ if live_pid_path_matches(path, b"/fdinfo") => Some(Self::ProcPidFdinfoDir),
            _ => None,
        }
    }

    // 构造 from inode 对应值，并在入口处建立字段之间的不变量。
    pub(super) fn from_inode(inode: u32) -> Option<Self> {
        match inode {
            VFS_BUILTIN_PROC_DIR_INODE => Some(Self::ProcDir),
            VFS_BUILTIN_PROC_MOUNTS_INODE => Some(Self::ProcMounts),
            VFS_BUILTIN_PROC_MEMINFO_INODE => Some(Self::ProcMeminfo),
            VFS_BUILTIN_PROC_CPUINFO_INODE => Some(Self::ProcCpuinfo),
            VFS_BUILTIN_PROC_BUDDYINFO_INODE => Some(Self::ProcBuddyinfo),
            VFS_BUILTIN_PROC_DUALARCH_INODE => Some(Self::ProcDualarch),
            VFS_BUILTIN_PROC_UPTIME_INODE => Some(Self::ProcUptime),
            VFS_BUILTIN_PROC_STAT_INODE => Some(Self::ProcStat),
            VFS_BUILTIN_PROC_LOADAVG_INODE => Some(Self::ProcLoadavg),
            VFS_BUILTIN_PROC_VERSION_INODE => Some(Self::ProcVersion),
            VFS_BUILTIN_PROC_FILESYSTEMS_INODE => Some(Self::ProcFilesystems),
            VFS_BUILTIN_PROC_NET_DIR_INODE => Some(Self::ProcNetDir),
            VFS_BUILTIN_PROC_NET_DEV_INODE => Some(Self::ProcNetDev),
            VFS_BUILTIN_PROC_NET_ROUTE_INODE => Some(Self::ProcNetRoute),
            VFS_BUILTIN_PROC_NET_TCP_INODE => Some(Self::ProcNetTcp),
            VFS_BUILTIN_PROC_NET_UDP_INODE => Some(Self::ProcNetUdp),
            VFS_BUILTIN_PROC_NET_RAW_INODE => Some(Self::ProcNetRaw),
            VFS_BUILTIN_PROC_NET_IF_INET6_INODE => Some(Self::ProcNetIfInet6),
            VFS_BUILTIN_PROC_NET_TCP6_INODE => Some(Self::ProcNetTcp6),
            VFS_BUILTIN_PROC_NET_UDP6_INODE => Some(Self::ProcNetUdp6),
            VFS_BUILTIN_PROC_NET_RAW6_INODE => Some(Self::ProcNetRaw6),
            VFS_BUILTIN_PROC_NET_UNIX_INODE => Some(Self::ProcNetUnix),
            VFS_BUILTIN_PROC_NET_SNMP_INODE => Some(Self::ProcNetSnmp),
            VFS_BUILTIN_PROC_NET_NETSTAT_INODE => Some(Self::ProcNetNetstat),
            VFS_BUILTIN_PROC_NET_SOCKSTAT_INODE => Some(Self::ProcNetSockstat),
            VFS_BUILTIN_PROC_NET_SOCKSTAT6_INODE => Some(Self::ProcNetSockstat6),
            VFS_BUILTIN_PROC_NET_PROTOCOLS_INODE => Some(Self::ProcNetProtocols),
            VFS_BUILTIN_PROC_SELF_DIR_INODE => Some(Self::ProcSelfDir),
            VFS_BUILTIN_PROC_SELF_STATUS_INODE => Some(Self::ProcSelfStatus),
            VFS_BUILTIN_PROC_SELF_STAT_INODE => Some(Self::ProcSelfStat),
            VFS_BUILTIN_PROC_SELF_LIMITS_INODE => Some(Self::ProcSelfLimits),
            VFS_BUILTIN_PROC_SELF_STATM_INODE => Some(Self::ProcSelfStatm),
            VFS_BUILTIN_PROC_SELF_MAPS_INODE => Some(Self::ProcSelfMaps),
            VFS_BUILTIN_PROC_SELF_MOUNTS_INODE => Some(Self::ProcSelfMounts),
            VFS_BUILTIN_PROC_SELF_MOUNTINFO_INODE => Some(Self::ProcSelfMountinfo),
            VFS_BUILTIN_PROC_SELF_CMDLINE_INODE => Some(Self::ProcSelfCmdline),
            VFS_BUILTIN_PROC_SELF_FD_DIR_INODE => Some(Self::ProcSelfFdDir),
            VFS_BUILTIN_PROC_SELF_FDINFO_DIR_INODE => Some(Self::ProcSelfFdinfoDir),
            VFS_BUILTIN_PROC_PID_DIR_INODE => Some(Self::ProcPidDir),
            VFS_BUILTIN_PROC_PID_STATUS_INODE => Some(Self::ProcPidStatus),
            VFS_BUILTIN_PROC_PID_STAT_INODE => Some(Self::ProcPidStat),
            VFS_BUILTIN_PROC_PID_LIMITS_INODE => Some(Self::ProcPidLimits),
            VFS_BUILTIN_PROC_PID_STATM_INODE => Some(Self::ProcPidStatm),
            VFS_BUILTIN_PROC_PID_MAPS_INODE => Some(Self::ProcPidMaps),
            VFS_BUILTIN_PROC_PID_MOUNTS_INODE => Some(Self::ProcPidMounts),
            VFS_BUILTIN_PROC_PID_MOUNTINFO_INODE => Some(Self::ProcPidMountinfo),
            VFS_BUILTIN_PROC_PID_CMDLINE_INODE => Some(Self::ProcPidCmdline),
            VFS_BUILTIN_PROC_PID_FD_DIR_INODE => Some(Self::ProcPidFdDir),
            VFS_BUILTIN_PROC_PID_FDINFO_DIR_INODE => Some(Self::ProcPidFdinfoDir),
            VFS_BUILTIN_PROC_SYS_DIR_INODE => Some(Self::ProcSysDir),
            VFS_BUILTIN_PROC_SYS_FS_DIR_INODE => Some(Self::ProcSysFsDir),
            VFS_BUILTIN_PROC_SYS_FS_MQUEUE_DIR_INODE => Some(Self::ProcSysFsMqueueDir),
            VFS_BUILTIN_PROC_SYS_FS_MQUEUE_QUEUES_MAX_INODE => Some(Self::ProcSysFsMqueueQueuesMax),
            VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSG_MAX_INODE => Some(Self::ProcSysFsMqueueMsgMax),
            VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSGSIZE_MAX_INODE => {
                Some(Self::ProcSysFsMqueueMsgsizeMax)
            }
            VFS_BUILTIN_PROC_SYS_KERNEL_DIR_INODE => Some(Self::ProcSysKernelDir),
            VFS_BUILTIN_PROC_SYS_KERNEL_OSTYPE_INODE => Some(Self::ProcSysKernelOstype),
            VFS_BUILTIN_PROC_SYS_KERNEL_OSRELEASE_INODE => Some(Self::ProcSysKernelOsrelease),
            VFS_BUILTIN_PROC_SYS_KERNEL_VERSION_INODE => Some(Self::ProcSysKernelVersion),
            VFS_BUILTIN_PROC_SYS_KERNEL_HOSTNAME_INODE => Some(Self::ProcSysKernelHostname),
            VFS_BUILTIN_PROC_SYS_KERNEL_DOMAINNAME_INODE => Some(Self::ProcSysKernelDomainname),
            VFS_BUILTIN_PROC_SYS_KERNEL_PID_MAX_INODE => Some(Self::ProcSysKernelPidMax),
            VFS_BUILTIN_PROC_SYS_KERNEL_THREADS_MAX_INODE => Some(Self::ProcSysKernelThreadsMax),
            VFS_BUILTIN_PROC_SYS_KERNEL_RANDOMIZE_VA_SPACE_INODE => {
                Some(Self::ProcSysKernelRandomizeVaSpace)
            }
            VFS_BUILTIN_PROC_SYS_KERNEL_PANIC_INODE => Some(Self::ProcSysKernelPanic),
            VFS_BUILTIN_PROC_SYS_KERNEL_NGROUPS_MAX_INODE => Some(Self::ProcSysKernelNgroupsMax),
            VFS_BUILTIN_PROC_SYS_KERNEL_CAP_LAST_CAP_INODE => Some(Self::ProcSysKernelCapLastCap),
            VFS_BUILTIN_PROC_SYS_VM_DIR_INODE => Some(Self::ProcSysVmDir),
            VFS_BUILTIN_PROC_SYS_VM_OVERCOMMIT_MEMORY_INODE => {
                Some(Self::ProcSysVmOvercommitMemory)
            }
            VFS_BUILTIN_PROC_SYS_VM_MAX_MAP_COUNT_INODE => Some(Self::ProcSysVmMaxMapCount),
            VFS_BUILTIN_PROC_SYS_VM_MMAP_MIN_ADDR_INODE => Some(Self::ProcSysVmMmapMinAddr),
            VFS_BUILTIN_PROC_SYS_VM_SWAPPINESS_INODE => Some(Self::ProcSysVmSwappiness),
            VFS_BUILTIN_PROC_SYS_VM_DIRTY_BACKGROUND_RATIO_INODE => {
                Some(Self::ProcSysVmDirtyBackgroundRatio)
            }
            VFS_BUILTIN_PROC_SYS_VM_DIRTY_RATIO_INODE => Some(Self::ProcSysVmDirtyRatio),
            VFS_BUILTIN_PROC_SYS_NET_DIR_INODE => Some(Self::ProcSysNetDir),
            VFS_BUILTIN_PROC_SYS_NET_CORE_DIR_INODE => Some(Self::ProcSysNetCoreDir),
            VFS_BUILTIN_PROC_SYS_NET_IPV4_DIR_INODE => Some(Self::ProcSysNetIpv4Dir),
            VFS_BUILTIN_PROC_SYS_NET_IPV6_DIR_INODE => Some(Self::ProcSysNetIpv6Dir),
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DIR_INODE => Some(Self::ProcSysNetIpv6ConfDir),
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DIR_INODE => {
                Some(Self::ProcSysNetIpv6ConfAllDir)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DIR_INODE => {
                Some(Self::ProcSysNetIpv6ConfDefaultDir)
            }
            VFS_BUILTIN_PROC_SYS_NET_CORE_SOMAXCONN_INODE => Some(Self::ProcSysNetCoreSomaxconn),
            VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_DEFAULT_INODE => {
                Some(Self::ProcSysNetCoreRmemDefault)
            }
            VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_MAX_INODE => Some(Self::ProcSysNetCoreRmemMax),
            VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_DEFAULT_INODE => {
                Some(Self::ProcSysNetCoreWmemDefault)
            }
            VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_MAX_INODE => Some(Self::ProcSysNetCoreWmemMax),
            VFS_BUILTIN_PROC_SYS_NET_CORE_NETDEV_MAX_BACKLOG_INODE => {
                Some(Self::ProcSysNetCoreNetdevMaxBacklog)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_FORWARD_INODE => Some(Self::ProcSysNetIpv4IpForward),
            VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_LOCAL_PORT_RANGE_INODE => {
                Some(Self::ProcSysNetIpv4IpLocalPortRange)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNCOOKIES_INODE => {
                Some(Self::ProcSysNetIpv4TcpSyncookies)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_FIN_TIMEOUT_INODE => {
                Some(Self::ProcSysNetIpv4TcpFinTimeout)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_TIME_INODE => {
                Some(Self::ProcSysNetIpv4TcpKeepaliveTime)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_INTVL_INODE => {
                Some(Self::ProcSysNetIpv4TcpKeepaliveIntvl)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_PROBES_INODE => {
                Some(Self::ProcSysNetIpv4TcpKeepaliveProbes)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYN_RETRIES_INODE => {
                Some(Self::ProcSysNetIpv4TcpSynRetries)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNACK_RETRIES_INODE => {
                Some(Self::ProcSysNetIpv4TcpSynackRetries)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES1_INODE => {
                Some(Self::ProcSysNetIpv4TcpRetries1)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES2_INODE => {
                Some(Self::ProcSysNetIpv4TcpRetries2)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_CONGESTION_CONTROL_INODE => {
                Some(Self::ProcSysNetIpv4TcpCongestionControl)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DISABLE_IPV6_INODE => {
                Some(Self::ProcSysNetIpv6ConfAllDisableIpv6)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_FORWARDING_INODE => {
                Some(Self::ProcSysNetIpv6ConfAllForwarding)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DISABLE_IPV6_INODE => {
                Some(Self::ProcSysNetIpv6ConfDefaultDisableIpv6)
            }
            VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_FORWARDING_INODE => {
                Some(Self::ProcSysNetIpv6ConfDefaultForwarding)
            }
            VFS_BUILTIN_DEV_DIR_INODE => Some(Self::DevDir),
            VFS_BUILTIN_DEV_NULL_INODE => Some(Self::DevNull),
            VFS_BUILTIN_DEV_ZERO_INODE => Some(Self::DevZero),
            VFS_BUILTIN_DEV_TTY_INODE => Some(Self::DevTty),
            VFS_BUILTIN_DEV_CONSOLE_INODE => Some(Self::DevConsole),
            VFS_BUILTIN_DEV_URANDOM_INODE => Some(Self::DevUrandom),
            VFS_BUILTIN_DEV_SHM_INODE => Some(Self::DevShm),
            VFS_BUILTIN_DEV_FD_LINK_INODE => Some(Self::DevFdLink),
            VFS_BUILTIN_DEV_STDIN_LINK_INODE => Some(Self::DevStdinLink),
            VFS_BUILTIN_DEV_STDOUT_LINK_INODE => Some(Self::DevStdoutLink),
            VFS_BUILTIN_DEV_STDERR_LINK_INODE => Some(Self::DevStderrLink),
            VFS_BUILTIN_DEV_MISC_INODE => Some(Self::DevMisc),
            VFS_BUILTIN_DEV_RTC_INODE => Some(Self::DevRtc),
            VFS_BUILTIN_TMP_DIR_INODE => Some(Self::TmpDir),
            VFS_BUILTIN_VAR_DIR_INODE => Some(Self::VarDir),
            VFS_BUILTIN_VAR_TMP_DIR_INODE => Some(Self::VarTmpDir),
            VFS_BUILTIN_RUN_DIR_INODE => Some(Self::RunDir),
            _ => None,
        }
    }

    // kind 是 VFS 的辅助函数，负责 kind 相关的状态更新或结果计算。
    pub(super) const fn kind(self) -> VfsNodeKind {
        match self {
            Self::ProcDir
            | Self::ProcSelfDir
            | Self::ProcSelfFdDir
            | Self::ProcSelfFdinfoDir
            | Self::ProcPidDir
            | Self::ProcPidFdDir
            | Self::ProcPidFdinfoDir
            | Self::ProcNetDir
            | Self::ProcSysDir
            | Self::ProcSysFsDir
            | Self::ProcSysFsMqueueDir
            | Self::ProcSysKernelDir
            | Self::ProcSysVmDir
            | Self::ProcSysNetDir
            | Self::ProcSysNetCoreDir
            | Self::ProcSysNetIpv4Dir
            | Self::ProcSysNetIpv6Dir
            | Self::ProcSysNetIpv6ConfDir
            | Self::ProcSysNetIpv6ConfAllDir
            | Self::ProcSysNetIpv6ConfDefaultDir
            | Self::DevDir
            | Self::DevShm
            | Self::DevMisc
            | Self::TmpDir
            | Self::VarDir
            | Self::VarTmpDir
            | Self::RunDir => VfsNodeKind::Directory,
            Self::DevNull
            | Self::DevZero
            | Self::DevTty
            | Self::DevConsole
            | Self::DevUrandom
            | Self::DevRtc => VfsNodeKind::CharacterDevice,
            Self::DevFdLink | Self::DevStdinLink | Self::DevStdoutLink | Self::DevStderrLink => {
                VfsNodeKind::Symlink
            }
            Self::ProcMounts
            | Self::ProcMeminfo
            | Self::ProcCpuinfo
            | Self::ProcBuddyinfo
            | Self::ProcDualarch
            | Self::ProcUptime
            | Self::ProcStat
            | Self::ProcLoadavg
            | Self::ProcVersion
            | Self::ProcFilesystems
            | Self::ProcNetDev
            | Self::ProcNetRoute
            | Self::ProcNetTcp
            | Self::ProcNetUdp
            | Self::ProcNetRaw
            | Self::ProcNetIfInet6
            | Self::ProcNetTcp6
            | Self::ProcNetUdp6
            | Self::ProcNetRaw6
            | Self::ProcNetUnix
            | Self::ProcNetSnmp
            | Self::ProcNetNetstat
            | Self::ProcNetSockstat
            | Self::ProcNetSockstat6
            | Self::ProcNetProtocols
            | Self::ProcSelfStatus
            | Self::ProcSelfStat
            | Self::ProcSelfLimits
            | Self::ProcSelfStatm
            | Self::ProcSelfMaps
            | Self::ProcSelfMounts
            | Self::ProcSelfMountinfo
            | Self::ProcSelfCmdline
            | Self::ProcPidStatus
            | Self::ProcPidStat
            | Self::ProcPidLimits
            | Self::ProcPidStatm
            | Self::ProcPidMaps
            | Self::ProcPidMounts
            | Self::ProcPidMountinfo
            | Self::ProcPidCmdline
            | Self::ProcSysKernelOstype
            | Self::ProcSysKernelOsrelease
            | Self::ProcSysKernelVersion
            | Self::ProcSysKernelHostname
            | Self::ProcSysKernelDomainname
            | Self::ProcSysKernelPidMax
            | Self::ProcSysKernelThreadsMax
            | Self::ProcSysKernelRandomizeVaSpace
            | Self::ProcSysKernelPanic
            | Self::ProcSysKernelNgroupsMax
            | Self::ProcSysKernelCapLastCap
            | Self::ProcSysVmOvercommitMemory
            | Self::ProcSysVmMaxMapCount
            | Self::ProcSysVmMmapMinAddr
            | Self::ProcSysVmSwappiness
            | Self::ProcSysVmDirtyBackgroundRatio
            | Self::ProcSysVmDirtyRatio
            | Self::ProcSysNetCoreSomaxconn
            | Self::ProcSysNetCoreRmemDefault
            | Self::ProcSysNetCoreRmemMax
            | Self::ProcSysNetCoreWmemDefault
            | Self::ProcSysNetCoreWmemMax
            | Self::ProcSysNetCoreNetdevMaxBacklog
            | Self::ProcSysNetIpv4IpForward
            | Self::ProcSysNetIpv4IpLocalPortRange
            | Self::ProcSysNetIpv4TcpSyncookies
            | Self::ProcSysNetIpv4TcpFinTimeout
            | Self::ProcSysNetIpv4TcpKeepaliveTime
            | Self::ProcSysNetIpv4TcpKeepaliveIntvl
            | Self::ProcSysNetIpv4TcpKeepaliveProbes
            | Self::ProcSysNetIpv4TcpSynRetries
            | Self::ProcSysNetIpv4TcpSynackRetries
            | Self::ProcSysNetIpv4TcpRetries1
            | Self::ProcSysNetIpv4TcpRetries2
            | Self::ProcSysNetIpv4TcpCongestionControl
            | Self::ProcSysNetIpv6ConfAllDisableIpv6
            | Self::ProcSysNetIpv6ConfAllForwarding
            | Self::ProcSysNetIpv6ConfDefaultDisableIpv6
            | Self::ProcSysNetIpv6ConfDefaultForwarding
            | Self::ProcSysFsMqueueQueuesMax
            | Self::ProcSysFsMqueueMsgMax
            | Self::ProcSysFsMqueueMsgsizeMax => VfsNodeKind::RegularFile,
        }
    }

    // mode 是 VFS 的辅助函数，负责 mode 相关的状态更新或结果计算。
    pub(super) const fn mode(self) -> u16 {
        match self {
            Self::ProcDir
            | Self::ProcSelfDir
            | Self::ProcSelfFdDir
            | Self::ProcSelfFdinfoDir
            | Self::ProcPidDir
            | Self::ProcPidFdDir
            | Self::ProcPidFdinfoDir
            | Self::ProcNetDir
            | Self::ProcSysDir
            | Self::ProcSysFsDir
            | Self::ProcSysFsMqueueDir
            | Self::ProcSysKernelDir
            | Self::ProcSysVmDir
            | Self::ProcSysNetDir
            | Self::ProcSysNetCoreDir
            | Self::ProcSysNetIpv4Dir
            | Self::ProcSysNetIpv6Dir
            | Self::ProcSysNetIpv6ConfDir
            | Self::ProcSysNetIpv6ConfAllDir
            | Self::ProcSysNetIpv6ConfDefaultDir
            | Self::DevDir
            | Self::DevMisc
            | Self::VarDir => VFS_BUILTIN_DIR_MODE,
            Self::DevShm | Self::TmpDir | Self::VarTmpDir | Self::RunDir => {
                VFS_BUILTIN_STICKY_TMP_DIR_MODE
            }
            Self::DevNull
            | Self::DevZero
            | Self::DevTty
            | Self::DevConsole
            | Self::DevUrandom
            | Self::DevRtc => VFS_BUILTIN_CHAR_MODE,
            Self::DevFdLink | Self::DevStdinLink | Self::DevStdoutLink | Self::DevStderrLink => {
                VFS_BUILTIN_SYMLINK_MODE
            }
            Self::ProcMounts
            | Self::ProcMeminfo
            | Self::ProcCpuinfo
            | Self::ProcBuddyinfo
            | Self::ProcDualarch
            | Self::ProcUptime
            | Self::ProcStat
            | Self::ProcLoadavg
            | Self::ProcVersion
            | Self::ProcFilesystems
            | Self::ProcNetDev
            | Self::ProcNetRoute
            | Self::ProcNetTcp
            | Self::ProcNetUdp
            | Self::ProcNetRaw
            | Self::ProcNetIfInet6
            | Self::ProcNetTcp6
            | Self::ProcNetUdp6
            | Self::ProcNetRaw6
            | Self::ProcNetUnix
            | Self::ProcNetSnmp
            | Self::ProcNetNetstat
            | Self::ProcNetSockstat
            | Self::ProcNetSockstat6
            | Self::ProcNetProtocols
            | Self::ProcSelfStatus
            | Self::ProcSelfStat
            | Self::ProcSelfLimits
            | Self::ProcSelfStatm
            | Self::ProcSelfMaps
            | Self::ProcSelfMounts
            | Self::ProcSelfMountinfo
            | Self::ProcSelfCmdline
            | Self::ProcPidStatus
            | Self::ProcPidStat
            | Self::ProcPidLimits
            | Self::ProcPidStatm
            | Self::ProcPidMaps
            | Self::ProcPidMounts
            | Self::ProcPidMountinfo
            | Self::ProcPidCmdline
            | Self::ProcSysKernelOstype
            | Self::ProcSysKernelOsrelease
            | Self::ProcSysKernelVersion
            | Self::ProcSysKernelHostname
            | Self::ProcSysKernelDomainname
            | Self::ProcSysKernelPidMax
            | Self::ProcSysKernelThreadsMax
            | Self::ProcSysKernelRandomizeVaSpace
            | Self::ProcSysKernelPanic
            | Self::ProcSysKernelNgroupsMax
            | Self::ProcSysKernelCapLastCap
            | Self::ProcSysVmOvercommitMemory
            | Self::ProcSysVmMaxMapCount
            | Self::ProcSysVmMmapMinAddr
            | Self::ProcSysVmSwappiness
            | Self::ProcSysVmDirtyBackgroundRatio
            | Self::ProcSysVmDirtyRatio
            | Self::ProcSysNetCoreSomaxconn
            | Self::ProcSysNetCoreRmemDefault
            | Self::ProcSysNetCoreRmemMax
            | Self::ProcSysNetCoreWmemDefault
            | Self::ProcSysNetCoreWmemMax
            | Self::ProcSysNetCoreNetdevMaxBacklog
            | Self::ProcSysNetIpv4IpForward
            | Self::ProcSysNetIpv4IpLocalPortRange
            | Self::ProcSysNetIpv4TcpSyncookies
            | Self::ProcSysNetIpv4TcpFinTimeout
            | Self::ProcSysNetIpv4TcpKeepaliveTime
            | Self::ProcSysNetIpv4TcpKeepaliveIntvl
            | Self::ProcSysNetIpv4TcpKeepaliveProbes
            | Self::ProcSysNetIpv4TcpSynRetries
            | Self::ProcSysNetIpv4TcpSynackRetries
            | Self::ProcSysNetIpv4TcpRetries1
            | Self::ProcSysNetIpv4TcpRetries2
            | Self::ProcSysNetIpv4TcpCongestionControl
            | Self::ProcSysNetIpv6ConfAllDisableIpv6
            | Self::ProcSysNetIpv6ConfAllForwarding
            | Self::ProcSysNetIpv6ConfDefaultDisableIpv6
            | Self::ProcSysNetIpv6ConfDefaultForwarding => VFS_BUILTIN_REG_MODE,
            Self::ProcSysFsMqueueQueuesMax
            | Self::ProcSysFsMqueueMsgMax
            | Self::ProcSysFsMqueueMsgsizeMax => VFS_BUILTIN_WRITABLE_REG_MODE,
        }
    }

    // inode 是 VFS 的辅助函数，负责 inode 相关的状态更新或结果计算。
    pub(super) const fn inode(self) -> u32 {
        match self {
            Self::ProcDir => VFS_BUILTIN_PROC_DIR_INODE,
            Self::ProcMounts => VFS_BUILTIN_PROC_MOUNTS_INODE,
            Self::ProcMeminfo => VFS_BUILTIN_PROC_MEMINFO_INODE,
            Self::ProcCpuinfo => VFS_BUILTIN_PROC_CPUINFO_INODE,
            Self::ProcBuddyinfo => VFS_BUILTIN_PROC_BUDDYINFO_INODE,
            Self::ProcDualarch => VFS_BUILTIN_PROC_DUALARCH_INODE,
            Self::ProcUptime => VFS_BUILTIN_PROC_UPTIME_INODE,
            Self::ProcStat => VFS_BUILTIN_PROC_STAT_INODE,
            Self::ProcLoadavg => VFS_BUILTIN_PROC_LOADAVG_INODE,
            Self::ProcVersion => VFS_BUILTIN_PROC_VERSION_INODE,
            Self::ProcFilesystems => VFS_BUILTIN_PROC_FILESYSTEMS_INODE,
            Self::ProcNetDir => VFS_BUILTIN_PROC_NET_DIR_INODE,
            Self::ProcNetDev => VFS_BUILTIN_PROC_NET_DEV_INODE,
            Self::ProcNetRoute => VFS_BUILTIN_PROC_NET_ROUTE_INODE,
            Self::ProcNetTcp => VFS_BUILTIN_PROC_NET_TCP_INODE,
            Self::ProcNetUdp => VFS_BUILTIN_PROC_NET_UDP_INODE,
            Self::ProcNetRaw => VFS_BUILTIN_PROC_NET_RAW_INODE,
            Self::ProcNetIfInet6 => VFS_BUILTIN_PROC_NET_IF_INET6_INODE,
            Self::ProcNetTcp6 => VFS_BUILTIN_PROC_NET_TCP6_INODE,
            Self::ProcNetUdp6 => VFS_BUILTIN_PROC_NET_UDP6_INODE,
            Self::ProcNetRaw6 => VFS_BUILTIN_PROC_NET_RAW6_INODE,
            Self::ProcNetUnix => VFS_BUILTIN_PROC_NET_UNIX_INODE,
            Self::ProcNetSnmp => VFS_BUILTIN_PROC_NET_SNMP_INODE,
            Self::ProcNetNetstat => VFS_BUILTIN_PROC_NET_NETSTAT_INODE,
            Self::ProcNetSockstat => VFS_BUILTIN_PROC_NET_SOCKSTAT_INODE,
            Self::ProcNetSockstat6 => VFS_BUILTIN_PROC_NET_SOCKSTAT6_INODE,
            Self::ProcNetProtocols => VFS_BUILTIN_PROC_NET_PROTOCOLS_INODE,
            Self::ProcSelfDir => VFS_BUILTIN_PROC_SELF_DIR_INODE,
            Self::ProcSelfStatus => VFS_BUILTIN_PROC_SELF_STATUS_INODE,
            Self::ProcSelfStat => VFS_BUILTIN_PROC_SELF_STAT_INODE,
            Self::ProcSelfLimits => VFS_BUILTIN_PROC_SELF_LIMITS_INODE,
            Self::ProcSelfStatm => VFS_BUILTIN_PROC_SELF_STATM_INODE,
            Self::ProcSelfMaps => VFS_BUILTIN_PROC_SELF_MAPS_INODE,
            Self::ProcSelfMounts => VFS_BUILTIN_PROC_SELF_MOUNTS_INODE,
            Self::ProcSelfMountinfo => VFS_BUILTIN_PROC_SELF_MOUNTINFO_INODE,
            Self::ProcSelfCmdline => VFS_BUILTIN_PROC_SELF_CMDLINE_INODE,
            Self::ProcSelfFdDir => VFS_BUILTIN_PROC_SELF_FD_DIR_INODE,
            Self::ProcSelfFdinfoDir => VFS_BUILTIN_PROC_SELF_FDINFO_DIR_INODE,
            Self::ProcPidDir => VFS_BUILTIN_PROC_PID_DIR_INODE,
            Self::ProcPidStatus => VFS_BUILTIN_PROC_PID_STATUS_INODE,
            Self::ProcPidStat => VFS_BUILTIN_PROC_PID_STAT_INODE,
            Self::ProcPidLimits => VFS_BUILTIN_PROC_PID_LIMITS_INODE,
            Self::ProcPidStatm => VFS_BUILTIN_PROC_PID_STATM_INODE,
            Self::ProcPidMaps => VFS_BUILTIN_PROC_PID_MAPS_INODE,
            Self::ProcPidMounts => VFS_BUILTIN_PROC_PID_MOUNTS_INODE,
            Self::ProcPidMountinfo => VFS_BUILTIN_PROC_PID_MOUNTINFO_INODE,
            Self::ProcPidCmdline => VFS_BUILTIN_PROC_PID_CMDLINE_INODE,
            Self::ProcPidFdDir => VFS_BUILTIN_PROC_PID_FD_DIR_INODE,
            Self::ProcPidFdinfoDir => VFS_BUILTIN_PROC_PID_FDINFO_DIR_INODE,
            Self::ProcSysDir => VFS_BUILTIN_PROC_SYS_DIR_INODE,
            Self::ProcSysFsDir => VFS_BUILTIN_PROC_SYS_FS_DIR_INODE,
            Self::ProcSysFsMqueueDir => VFS_BUILTIN_PROC_SYS_FS_MQUEUE_DIR_INODE,
            Self::ProcSysFsMqueueQueuesMax => VFS_BUILTIN_PROC_SYS_FS_MQUEUE_QUEUES_MAX_INODE,
            Self::ProcSysFsMqueueMsgMax => VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSG_MAX_INODE,
            Self::ProcSysFsMqueueMsgsizeMax => VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSGSIZE_MAX_INODE,
            Self::ProcSysKernelDir => VFS_BUILTIN_PROC_SYS_KERNEL_DIR_INODE,
            Self::ProcSysKernelOstype => VFS_BUILTIN_PROC_SYS_KERNEL_OSTYPE_INODE,
            Self::ProcSysKernelOsrelease => VFS_BUILTIN_PROC_SYS_KERNEL_OSRELEASE_INODE,
            Self::ProcSysKernelVersion => VFS_BUILTIN_PROC_SYS_KERNEL_VERSION_INODE,
            Self::ProcSysKernelHostname => VFS_BUILTIN_PROC_SYS_KERNEL_HOSTNAME_INODE,
            Self::ProcSysKernelDomainname => VFS_BUILTIN_PROC_SYS_KERNEL_DOMAINNAME_INODE,
            Self::ProcSysKernelPidMax => VFS_BUILTIN_PROC_SYS_KERNEL_PID_MAX_INODE,
            Self::ProcSysKernelThreadsMax => VFS_BUILTIN_PROC_SYS_KERNEL_THREADS_MAX_INODE,
            Self::ProcSysKernelRandomizeVaSpace => {
                VFS_BUILTIN_PROC_SYS_KERNEL_RANDOMIZE_VA_SPACE_INODE
            }
            Self::ProcSysKernelPanic => VFS_BUILTIN_PROC_SYS_KERNEL_PANIC_INODE,
            Self::ProcSysKernelNgroupsMax => VFS_BUILTIN_PROC_SYS_KERNEL_NGROUPS_MAX_INODE,
            Self::ProcSysKernelCapLastCap => VFS_BUILTIN_PROC_SYS_KERNEL_CAP_LAST_CAP_INODE,
            Self::ProcSysVmDir => VFS_BUILTIN_PROC_SYS_VM_DIR_INODE,
            Self::ProcSysVmOvercommitMemory => VFS_BUILTIN_PROC_SYS_VM_OVERCOMMIT_MEMORY_INODE,
            Self::ProcSysVmMaxMapCount => VFS_BUILTIN_PROC_SYS_VM_MAX_MAP_COUNT_INODE,
            Self::ProcSysVmMmapMinAddr => VFS_BUILTIN_PROC_SYS_VM_MMAP_MIN_ADDR_INODE,
            Self::ProcSysVmSwappiness => VFS_BUILTIN_PROC_SYS_VM_SWAPPINESS_INODE,
            Self::ProcSysVmDirtyBackgroundRatio => {
                VFS_BUILTIN_PROC_SYS_VM_DIRTY_BACKGROUND_RATIO_INODE
            }
            Self::ProcSysVmDirtyRatio => VFS_BUILTIN_PROC_SYS_VM_DIRTY_RATIO_INODE,
            Self::ProcSysNetDir => VFS_BUILTIN_PROC_SYS_NET_DIR_INODE,
            Self::ProcSysNetCoreDir => VFS_BUILTIN_PROC_SYS_NET_CORE_DIR_INODE,
            Self::ProcSysNetIpv4Dir => VFS_BUILTIN_PROC_SYS_NET_IPV4_DIR_INODE,
            Self::ProcSysNetIpv6Dir => VFS_BUILTIN_PROC_SYS_NET_IPV6_DIR_INODE,
            Self::ProcSysNetIpv6ConfDir => VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DIR_INODE,
            Self::ProcSysNetIpv6ConfAllDir => VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DIR_INODE,
            Self::ProcSysNetIpv6ConfDefaultDir => {
                VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DIR_INODE
            }
            Self::ProcSysNetCoreSomaxconn => VFS_BUILTIN_PROC_SYS_NET_CORE_SOMAXCONN_INODE,
            Self::ProcSysNetCoreRmemDefault => VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_DEFAULT_INODE,
            Self::ProcSysNetCoreRmemMax => VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_MAX_INODE,
            Self::ProcSysNetCoreWmemDefault => VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_DEFAULT_INODE,
            Self::ProcSysNetCoreWmemMax => VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_MAX_INODE,
            Self::ProcSysNetCoreNetdevMaxBacklog => {
                VFS_BUILTIN_PROC_SYS_NET_CORE_NETDEV_MAX_BACKLOG_INODE
            }
            Self::ProcSysNetIpv4IpForward => VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_FORWARD_INODE,
            Self::ProcSysNetIpv4IpLocalPortRange => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_LOCAL_PORT_RANGE_INODE
            }
            Self::ProcSysNetIpv4TcpSyncookies => VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNCOOKIES_INODE,
            Self::ProcSysNetIpv4TcpFinTimeout => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_FIN_TIMEOUT_INODE
            }
            Self::ProcSysNetIpv4TcpKeepaliveTime => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_TIME_INODE
            }
            Self::ProcSysNetIpv4TcpKeepaliveIntvl => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_INTVL_INODE
            }
            Self::ProcSysNetIpv4TcpKeepaliveProbes => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_PROBES_INODE
            }
            Self::ProcSysNetIpv4TcpSynRetries => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYN_RETRIES_INODE
            }
            Self::ProcSysNetIpv4TcpSynackRetries => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNACK_RETRIES_INODE
            }
            Self::ProcSysNetIpv4TcpRetries1 => VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES1_INODE,
            Self::ProcSysNetIpv4TcpRetries2 => VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES2_INODE,
            Self::ProcSysNetIpv4TcpCongestionControl => {
                VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_CONGESTION_CONTROL_INODE
            }
            Self::ProcSysNetIpv6ConfAllDisableIpv6 => {
                VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DISABLE_IPV6_INODE
            }
            Self::ProcSysNetIpv6ConfAllForwarding => {
                VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_FORWARDING_INODE
            }
            Self::ProcSysNetIpv6ConfDefaultDisableIpv6 => {
                VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DISABLE_IPV6_INODE
            }
            Self::ProcSysNetIpv6ConfDefaultForwarding => {
                VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_FORWARDING_INODE
            }
            Self::DevDir => VFS_BUILTIN_DEV_DIR_INODE,
            Self::DevNull => VFS_BUILTIN_DEV_NULL_INODE,
            Self::DevZero => VFS_BUILTIN_DEV_ZERO_INODE,
            Self::DevTty => VFS_BUILTIN_DEV_TTY_INODE,
            Self::DevConsole => VFS_BUILTIN_DEV_CONSOLE_INODE,
            Self::DevUrandom => VFS_BUILTIN_DEV_URANDOM_INODE,
            Self::DevShm => VFS_BUILTIN_DEV_SHM_INODE,
            Self::DevFdLink => VFS_BUILTIN_DEV_FD_LINK_INODE,
            Self::DevStdinLink => VFS_BUILTIN_DEV_STDIN_LINK_INODE,
            Self::DevStdoutLink => VFS_BUILTIN_DEV_STDOUT_LINK_INODE,
            Self::DevStderrLink => VFS_BUILTIN_DEV_STDERR_LINK_INODE,
            Self::DevMisc => VFS_BUILTIN_DEV_MISC_INODE,
            Self::DevRtc => VFS_BUILTIN_DEV_RTC_INODE,
            Self::TmpDir => VFS_BUILTIN_TMP_DIR_INODE,
            Self::VarDir => VFS_BUILTIN_VAR_DIR_INODE,
            Self::VarTmpDir => VFS_BUILTIN_VAR_TMP_DIR_INODE,
            Self::RunDir => VFS_BUILTIN_RUN_DIR_INODE,
        }
    }

    // byte_len 是 VFS 的辅助函数，负责 byte len 相关的状态更新或结果计算。
    pub(super) fn byte_len(self, mounts: &VfsMountTable) -> u64 {
        match self {
            Self::ProcMounts | Self::ProcSelfMounts | Self::ProcPidMounts => {
                proc_mounts_len(mounts) as u64
            }
            Self::ProcSelfMountinfo | Self::ProcPidMountinfo => proc_mountinfo_len(mounts) as u64,
            Self::ProcCpuinfo => PROC_CPUINFO_BYTES.len() as u64,
            Self::ProcBuddyinfo
            | Self::ProcMeminfo
            | Self::ProcDualarch
            | Self::ProcUptime
            | Self::ProcStat
            | Self::ProcLoadavg
            | Self::ProcSelfStatus
            | Self::ProcSelfStat
            | Self::ProcSelfLimits
            | Self::ProcSelfStatm
            | Self::ProcSelfMaps
            | Self::ProcPidStatus
            | Self::ProcPidStat
            | Self::ProcPidLimits
            | Self::ProcPidStatm
            | Self::ProcPidMaps => proc_generated_len(self) as u64,
            Self::ProcSysFsMqueueQueuesMax
            | Self::ProcSysFsMqueueMsgMax
            | Self::ProcSysFsMqueueMsgsizeMax => proc_mqueue_sysctl_len(self) as u64,
            Self::ProcSysKernelOstype
            | Self::ProcSysKernelOsrelease
            | Self::ProcSysKernelVersion
            | Self::ProcSysKernelHostname
            | Self::ProcSysKernelDomainname
            | Self::ProcSysKernelPidMax
            | Self::ProcSysKernelThreadsMax
            | Self::ProcSysKernelRandomizeVaSpace
            | Self::ProcSysKernelPanic
            | Self::ProcSysKernelNgroupsMax
            | Self::ProcSysKernelCapLastCap
            | Self::ProcSysVmOvercommitMemory
            | Self::ProcSysVmMaxMapCount
            | Self::ProcSysVmMmapMinAddr
            | Self::ProcSysVmSwappiness
            | Self::ProcSysVmDirtyBackgroundRatio
            | Self::ProcSysVmDirtyRatio
            | Self::ProcSysNetCoreSomaxconn
            | Self::ProcSysNetCoreRmemDefault
            | Self::ProcSysNetCoreRmemMax
            | Self::ProcSysNetCoreWmemDefault
            | Self::ProcSysNetCoreWmemMax
            | Self::ProcSysNetCoreNetdevMaxBacklog
            | Self::ProcSysNetIpv4IpForward
            | Self::ProcSysNetIpv4IpLocalPortRange
            | Self::ProcSysNetIpv4TcpSyncookies
            | Self::ProcSysNetIpv4TcpFinTimeout
            | Self::ProcSysNetIpv4TcpKeepaliveTime
            | Self::ProcSysNetIpv4TcpKeepaliveIntvl
            | Self::ProcSysNetIpv4TcpKeepaliveProbes
            | Self::ProcSysNetIpv4TcpSynRetries
            | Self::ProcSysNetIpv4TcpSynackRetries
            | Self::ProcSysNetIpv4TcpRetries1
            | Self::ProcSysNetIpv4TcpRetries2
            | Self::ProcSysNetIpv4TcpCongestionControl
            | Self::ProcSysNetIpv6ConfAllDisableIpv6
            | Self::ProcSysNetIpv6ConfAllForwarding
            | Self::ProcSysNetIpv6ConfDefaultDisableIpv6
            | Self::ProcSysNetIpv6ConfDefaultForwarding => self
                .proc_sys_static_bytes()
                .map_or(0, |bytes| bytes.len() as u64),
            Self::ProcVersion => PROC_VERSION_BYTES.len() as u64,
            Self::ProcFilesystems => PROC_FILESYSTEMS_BYTES.len() as u64,
            Self::ProcNetDev => PROC_NET_DEV_BYTES.len() as u64,
            Self::ProcNetRoute => PROC_NET_ROUTE_BYTES.len() as u64,
            Self::ProcNetTcp => PROC_NET_TCP_BYTES.len() as u64,
            Self::ProcNetUdp => PROC_NET_UDP_BYTES.len() as u64,
            Self::ProcNetRaw => PROC_NET_RAW_BYTES.len() as u64,
            Self::ProcNetIfInet6 => PROC_NET_IF_INET6_BYTES.len() as u64,
            Self::ProcNetTcp6 => PROC_NET_TCP_BYTES.len() as u64,
            Self::ProcNetUdp6 => PROC_NET_UDP_BYTES.len() as u64,
            Self::ProcNetRaw6 => PROC_NET_RAW_BYTES.len() as u64,
            Self::ProcNetUnix => PROC_NET_UNIX_BYTES.len() as u64,
            Self::ProcNetSnmp => PROC_NET_SNMP_BYTES.len() as u64,
            Self::ProcNetNetstat => PROC_NET_NETSTAT_BYTES.len() as u64,
            Self::ProcNetSockstat => PROC_NET_SOCKSTAT_BYTES.len() as u64,
            Self::ProcNetSockstat6 => PROC_NET_SOCKSTAT6_BYTES.len() as u64,
            Self::ProcNetProtocols => PROC_NET_PROTOCOLS_BYTES.len() as u64,
            Self::ProcSelfCmdline | Self::ProcPidCmdline => 0,
            Self::DevFdLink | Self::DevStdinLink | Self::DevStdoutLink | Self::DevStderrLink => {
                self.static_link_target()
                    .map_or(0, |target| target.len() as u64)
            }
            Self::ProcDir
            | Self::ProcSelfDir
            | Self::ProcSelfFdDir
            | Self::ProcSelfFdinfoDir
            | Self::ProcPidDir
            | Self::ProcPidFdDir
            | Self::ProcPidFdinfoDir
            | Self::ProcNetDir
            | Self::ProcSysDir
            | Self::ProcSysFsDir
            | Self::ProcSysFsMqueueDir
            | Self::ProcSysKernelDir
            | Self::ProcSysVmDir
            | Self::ProcSysNetDir
            | Self::ProcSysNetCoreDir
            | Self::ProcSysNetIpv4Dir
            | Self::ProcSysNetIpv6Dir
            | Self::ProcSysNetIpv6ConfDir
            | Self::ProcSysNetIpv6ConfAllDir
            | Self::ProcSysNetIpv6ConfDefaultDir
            | Self::DevDir
            | Self::DevShm
            | Self::DevNull
            | Self::DevZero
            | Self::DevTty
            | Self::DevConsole
            | Self::DevUrandom
            | Self::DevMisc
            | Self::DevRtc
            | Self::TmpDir
            | Self::VarTmpDir
            | Self::RunDir => 0,
            Self::VarDir => 1,
        }
    }

    // identity 是 VFS 的辅助函数，负责 identity 相关的状态更新或结果计算。
    pub(super) fn identity(self, mounts: &VfsMountTable) -> FileIdentity {
        let len = self.byte_len(mounts);
        FileIdentity::new(
            self.inode(),
            len,
            false,
            self.mode(),
            1,
            blocks_for_len(len as usize),
            self.kind(),
        )
    }

    // identity_with_len 是 VFS 的辅助函数，负责 identity with len 相关的状态更新或结果计算。
    pub(super) fn identity_with_len(self, byte_len: usize) -> FileIdentity {
        FileIdentity::new(
            self.inode(),
            byte_len as u64,
            false,
            self.mode(),
            1,
            blocks_for_len(byte_len),
            self.kind(),
        )
    }

    // 返回 proc sys static bytes 字段或派生状态，让调用方无需直接访问内部结构。
    fn proc_sys_static_bytes(self) -> Option<&'static [u8]> {
        match self {
            Self::ProcSysKernelOstype => Some(PROC_SYSCTL_OSTYPE_BYTES),
            Self::ProcSysKernelOsrelease => Some(PROC_SYSCTL_OSRELEASE_BYTES),
            Self::ProcSysKernelVersion => Some(PROC_SYSCTL_VERSION_BYTES),
            Self::ProcSysKernelHostname => Some(PROC_SYSCTL_HOSTNAME_BYTES),
            Self::ProcSysKernelDomainname => Some(PROC_SYSCTL_DOMAINNAME_BYTES),
            Self::ProcSysKernelPidMax => Some(PROC_SYSCTL_PID_MAX_BYTES),
            Self::ProcSysKernelThreadsMax => Some(PROC_SYSCTL_THREADS_MAX_BYTES),
            Self::ProcSysKernelRandomizeVaSpace | Self::ProcSysKernelPanic => {
                Some(PROC_SYSCTL_ZERO_BYTES)
            }
            Self::ProcSysKernelNgroupsMax => Some(PROC_SYSCTL_NGROUPS_MAX_BYTES),
            Self::ProcSysKernelCapLastCap => Some(PROC_SYSCTL_CAP_LAST_CAP_BYTES),
            Self::ProcSysVmOvercommitMemory => Some(PROC_SYSCTL_OVERCOMMIT_MEMORY_BYTES),
            Self::ProcSysVmMaxMapCount => Some(PROC_SYSCTL_MAX_MAP_COUNT_BYTES),
            Self::ProcSysVmMmapMinAddr => Some(PROC_SYSCTL_MMAP_MIN_ADDR_BYTES),
            Self::ProcSysVmSwappiness => Some(PROC_SYSCTL_SWAPPINESS_BYTES),
            Self::ProcSysVmDirtyBackgroundRatio => Some(PROC_SYSCTL_DIRTY_BACKGROUND_RATIO_BYTES),
            Self::ProcSysVmDirtyRatio => Some(PROC_SYSCTL_DIRTY_RATIO_BYTES),
            Self::ProcSysNetCoreSomaxconn => Some(PROC_SYSCTL_SOMAXCONN_BYTES),
            Self::ProcSysNetCoreRmemDefault
            | Self::ProcSysNetCoreRmemMax
            | Self::ProcSysNetCoreWmemDefault
            | Self::ProcSysNetCoreWmemMax => Some(PROC_SYSCTL_SOCKET_BUFFER_BYTES),
            Self::ProcSysNetCoreNetdevMaxBacklog => Some(PROC_SYSCTL_NETDEV_MAX_BACKLOG_BYTES),
            Self::ProcSysNetIpv4IpForward
            | Self::ProcSysNetIpv6ConfAllDisableIpv6
            | Self::ProcSysNetIpv6ConfAllForwarding
            | Self::ProcSysNetIpv6ConfDefaultDisableIpv6
            | Self::ProcSysNetIpv6ConfDefaultForwarding => Some(PROC_SYSCTL_ZERO_BYTES),
            Self::ProcSysNetIpv4IpLocalPortRange => Some(PROC_SYSCTL_IP_LOCAL_PORT_RANGE_BYTES),
            Self::ProcSysNetIpv4TcpSyncookies => Some(PROC_SYSCTL_ONE_BYTES),
            Self::ProcSysNetIpv4TcpFinTimeout => Some(PROC_SYSCTL_TCP_FIN_TIMEOUT_BYTES),
            Self::ProcSysNetIpv4TcpKeepaliveTime => Some(PROC_SYSCTL_TCP_KEEPALIVE_TIME_BYTES),
            Self::ProcSysNetIpv4TcpKeepaliveIntvl => Some(PROC_SYSCTL_TCP_KEEPALIVE_INTVL_BYTES),
            Self::ProcSysNetIpv4TcpKeepaliveProbes => Some(PROC_SYSCTL_TCP_KEEPALIVE_PROBES_BYTES),
            Self::ProcSysNetIpv4TcpSynRetries => Some(PROC_SYSCTL_TCP_SYN_RETRIES_BYTES),
            Self::ProcSysNetIpv4TcpSynackRetries => Some(PROC_SYSCTL_TCP_SYNACK_RETRIES_BYTES),
            Self::ProcSysNetIpv4TcpRetries1 => Some(PROC_SYSCTL_TCP_RETRIES1_BYTES),
            Self::ProcSysNetIpv4TcpRetries2 => Some(PROC_SYSCTL_TCP_RETRIES2_BYTES),
            Self::ProcSysNetIpv4TcpCongestionControl => {
                Some(PROC_SYSCTL_TCP_CONGESTION_CONTROL_BYTES)
            }
            _ => None,
        }
    }

    // writable_device 是 VFS 的辅助函数，负责 writable device 相关的状态更新或结果计算。
    pub(super) const fn writable_device(self) -> bool {
        matches!(
            self,
            Self::DevNull
                | Self::DevZero
                | Self::DevTty
                | Self::DevConsole
                | Self::DevUrandom
                | Self::DevRtc
        )
    }

    // writable_builtin 是 VFS 的辅助函数，负责 writable builtin 相关的状态更新或结果计算。
    pub(super) const fn writable_builtin(self) -> bool {
        self.writable_device()
            || matches!(
                self,
                Self::ProcSysFsMqueueQueuesMax
                    | Self::ProcSysFsMqueueMsgMax
                    | Self::ProcSysFsMqueueMsgsizeMax
            )
    }

    // static_link_target 是 VFS 的辅助函数，负责 static link target 相关的状态更新或结果计算。
    pub(super) const fn static_link_target(self) -> Option<&'static [u8]> {
        match self {
            Self::DevFdLink => Some(b"/proc/self/fd"),
            Self::DevStdinLink => Some(b"/proc/self/fd/0"),
            Self::DevStdoutLink => Some(b"/proc/self/fd/1"),
            Self::DevStderrLink => Some(b"/proc/self/fd/2"),
            _ => None,
        }
    }
}

// builtin_stat 是 VFS 的辅助函数，负责 builtin stat 相关的状态更新或结果计算。
pub fn builtin_stat(path: VfsPath<'_>, mounts: &VfsMountTable) -> Option<VfsStat> {
    BuiltinNode::from_path(path.bytes())
        .map(|node| VfsStat::new(node.identity(mounts), VFS_BUILTIN_BLOCK_SIZE))
}

// builtin_open 是 VFS 的辅助函数，负责 builtin open 相关的状态更新或结果计算。
pub fn builtin_open(
    path: VfsPath<'_>,
    options: OpenOptions,
    mounts: &VfsMountTable,
) -> Result<Option<OpenFileDescription>, VfsError> {
    let node = match BuiltinNode::from_path(path.bytes()) {
        Some(node) => node,
        None => return Ok(None),
    };
    if options.create() && options.exclusive() {
        return Err(VfsError::AlreadyExists);
    }
    if options.directory_required() && !node.kind().is_directory() {
        return Err(VfsError::DirectoryExpected);
    }
    if node.kind().is_symlink() {
        return Err(VfsError::UnsupportedPath);
    }
    if !node.kind().is_directory() && !node.writable_builtin() && options.writable() {
        return Err(VfsError::UnsupportedPath);
    }
    let identity = node.identity(mounts);
    Ok(Some(OpenFileDescription::with_path_options(
        identity,
        options,
        VfsPathBuffer::from_absolute(path.bytes())?,
    )))
}

// builtin_stat_open 是 VFS 的辅助函数，负责 builtin stat open 相关的状态更新或结果计算。
pub fn builtin_stat_open(file: OpenFileDescription, mounts: &VfsMountTable) -> Option<VfsStat> {
    BuiltinNode::from_inode(file.identity().inode())
        .map(|node| VfsStat::new(node.identity(mounts), VFS_BUILTIN_BLOCK_SIZE))
}

// builtin_directory_uses_overlay_entries 是 VFS 的辅助函数，负责 builtin directory uses overlay entries 相关的状态更新或结果计算。
pub fn builtin_directory_uses_overlay_entries(file: OpenFileDescription) -> bool {
    matches!(
        BuiltinNode::from_inode(file.identity().inode()),
        Some(
            BuiltinNode::DevShm
                | BuiltinNode::TmpDir
                | BuiltinNode::VarDir
                | BuiltinNode::VarTmpDir
                | BuiltinNode::RunDir
        )
    )
}

// builtin_readlink 是 VFS 的辅助函数，负责 builtin readlink 相关的状态更新或结果计算。
pub fn builtin_readlink(path: VfsPath<'_>, out: &mut [u8]) -> Option<Result<usize, VfsError>> {
    let node = BuiltinNode::from_path(path.bytes())?;
    let target = node.static_link_target()?;
    Some(Ok(copy_link_target(target, out)))
}

// builtin_read_at 是 VFS 的辅助函数，负责 builtin read at 相关的状态更新或结果计算。
pub fn builtin_read_at(
    file: OpenFileDescription,
    mounts: &VfsMountTable,
    offset: u64,
    out: &mut [u8],
) -> Option<Result<usize, VfsError>> {
    let node = BuiltinNode::from_inode(file.identity().inode())?;
    Some(match node {
        BuiltinNode::ProcMounts | BuiltinNode::ProcSelfMounts | BuiltinNode::ProcPidMounts => {
            let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
            let len = write_proc_mounts(mounts, &mut text);
            Ok(read_builtin_bytes(&text[..len], offset, out))
        }
        BuiltinNode::ProcSelfMountinfo | BuiltinNode::ProcPidMountinfo => {
            let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
            let len = write_proc_mountinfo(mounts, &mut text);
            Ok(read_builtin_bytes(&text[..len], offset, out))
        }
        BuiltinNode::ProcCpuinfo => Ok(read_builtin_bytes(PROC_CPUINFO_BYTES, offset, out)),
        BuiltinNode::ProcBuddyinfo
        | BuiltinNode::ProcMeminfo
        | BuiltinNode::ProcDualarch
        | BuiltinNode::ProcUptime
        | BuiltinNode::ProcStat
        | BuiltinNode::ProcLoadavg
        | BuiltinNode::ProcSelfStatus
        | BuiltinNode::ProcSelfStat
        | BuiltinNode::ProcSelfLimits
        | BuiltinNode::ProcSelfStatm
        | BuiltinNode::ProcSelfMaps
        | BuiltinNode::ProcPidStatus
        | BuiltinNode::ProcPidStat
        | BuiltinNode::ProcPidLimits
        | BuiltinNode::ProcPidStatm
        | BuiltinNode::ProcPidMaps => {
            let mut text = [0u8; VFS_BUILTIN_TEXT_BYTES];
            let len = write_proc_generated(node, current_proc_snapshot(), &mut text);
            Ok(read_builtin_bytes(&text[..len], offset, out))
        }
        BuiltinNode::ProcVersion => Ok(read_builtin_bytes(PROC_VERSION_BYTES, offset, out)),
        BuiltinNode::ProcFilesystems => Ok(read_builtin_bytes(PROC_FILESYSTEMS_BYTES, offset, out)),
        BuiltinNode::ProcNetDev => Ok(read_builtin_bytes(PROC_NET_DEV_BYTES, offset, out)),
        BuiltinNode::ProcNetRoute => Ok(read_builtin_bytes(PROC_NET_ROUTE_BYTES, offset, out)),
        BuiltinNode::ProcNetTcp => Ok(read_builtin_bytes(PROC_NET_TCP_BYTES, offset, out)),
        BuiltinNode::ProcNetUdp => Ok(read_builtin_bytes(PROC_NET_UDP_BYTES, offset, out)),
        BuiltinNode::ProcNetRaw => Ok(read_builtin_bytes(PROC_NET_RAW_BYTES, offset, out)),
        BuiltinNode::ProcNetIfInet6 => Ok(read_builtin_bytes(PROC_NET_IF_INET6_BYTES, offset, out)),
        BuiltinNode::ProcNetTcp6 => Ok(read_builtin_bytes(PROC_NET_TCP_BYTES, offset, out)),
        BuiltinNode::ProcNetUdp6 => Ok(read_builtin_bytes(PROC_NET_UDP_BYTES, offset, out)),
        BuiltinNode::ProcNetRaw6 => Ok(read_builtin_bytes(PROC_NET_RAW_BYTES, offset, out)),
        BuiltinNode::ProcNetUnix => Ok(read_builtin_bytes(PROC_NET_UNIX_BYTES, offset, out)),
        BuiltinNode::ProcNetSnmp => Ok(read_builtin_bytes(PROC_NET_SNMP_BYTES, offset, out)),
        BuiltinNode::ProcNetNetstat => Ok(read_builtin_bytes(PROC_NET_NETSTAT_BYTES, offset, out)),
        BuiltinNode::ProcNetSockstat => {
            Ok(read_builtin_bytes(PROC_NET_SOCKSTAT_BYTES, offset, out))
        }
        BuiltinNode::ProcNetSockstat6 => {
            Ok(read_builtin_bytes(PROC_NET_SOCKSTAT6_BYTES, offset, out))
        }
        BuiltinNode::ProcNetProtocols => {
            Ok(read_builtin_bytes(PROC_NET_PROTOCOLS_BYTES, offset, out))
        }
        BuiltinNode::ProcSysFsMqueueQueuesMax
        | BuiltinNode::ProcSysFsMqueueMsgMax
        | BuiltinNode::ProcSysFsMqueueMsgsizeMax => {
            let mut text = [0u8; 32];
            let len = write_proc_mqueue_sysctl(node, &mut text);
            Ok(read_builtin_bytes(&text[..len], offset, out))
        }
        BuiltinNode::ProcSysKernelOstype
        | BuiltinNode::ProcSysKernelOsrelease
        | BuiltinNode::ProcSysKernelVersion
        | BuiltinNode::ProcSysKernelHostname
        | BuiltinNode::ProcSysKernelDomainname
        | BuiltinNode::ProcSysKernelPidMax
        | BuiltinNode::ProcSysKernelThreadsMax
        | BuiltinNode::ProcSysKernelRandomizeVaSpace
        | BuiltinNode::ProcSysKernelPanic
        | BuiltinNode::ProcSysKernelNgroupsMax
        | BuiltinNode::ProcSysKernelCapLastCap
        | BuiltinNode::ProcSysVmOvercommitMemory
        | BuiltinNode::ProcSysVmMaxMapCount
        | BuiltinNode::ProcSysVmMmapMinAddr
        | BuiltinNode::ProcSysVmSwappiness
        | BuiltinNode::ProcSysVmDirtyBackgroundRatio
        | BuiltinNode::ProcSysVmDirtyRatio
        | BuiltinNode::ProcSysNetCoreSomaxconn
        | BuiltinNode::ProcSysNetCoreRmemDefault
        | BuiltinNode::ProcSysNetCoreRmemMax
        | BuiltinNode::ProcSysNetCoreWmemDefault
        | BuiltinNode::ProcSysNetCoreWmemMax
        | BuiltinNode::ProcSysNetCoreNetdevMaxBacklog
        | BuiltinNode::ProcSysNetIpv4IpForward
        | BuiltinNode::ProcSysNetIpv4IpLocalPortRange
        | BuiltinNode::ProcSysNetIpv4TcpSyncookies
        | BuiltinNode::ProcSysNetIpv4TcpFinTimeout
        | BuiltinNode::ProcSysNetIpv4TcpKeepaliveTime
        | BuiltinNode::ProcSysNetIpv4TcpKeepaliveIntvl
        | BuiltinNode::ProcSysNetIpv4TcpKeepaliveProbes
        | BuiltinNode::ProcSysNetIpv4TcpSynRetries
        | BuiltinNode::ProcSysNetIpv4TcpSynackRetries
        | BuiltinNode::ProcSysNetIpv4TcpRetries1
        | BuiltinNode::ProcSysNetIpv4TcpRetries2
        | BuiltinNode::ProcSysNetIpv4TcpCongestionControl
        | BuiltinNode::ProcSysNetIpv6ConfAllDisableIpv6
        | BuiltinNode::ProcSysNetIpv6ConfAllForwarding
        | BuiltinNode::ProcSysNetIpv6ConfDefaultDisableIpv6
        | BuiltinNode::ProcSysNetIpv6ConfDefaultForwarding => match node.proc_sys_static_bytes() {
            Some(bytes) => Ok(read_builtin_bytes(bytes, offset, out)),
            None => Err(VfsError::UnsupportedPath),
        },
        BuiltinNode::ProcSelfCmdline | BuiltinNode::ProcPidCmdline => Ok(0),
        BuiltinNode::DevZero => {
            fill_zeroes(out);
            Ok(out.len())
        }
        BuiltinNode::DevUrandom => {
            fill_urandom(offset, out);
            Ok(out.len())
        }
        BuiltinNode::DevNull | BuiltinNode::DevRtc => Ok(0),
        BuiltinNode::DevTty | BuiltinNode::DevConsole => Ok(0),
        BuiltinNode::ProcDir
        | BuiltinNode::ProcSelfDir
        | BuiltinNode::ProcSelfFdDir
        | BuiltinNode::ProcSelfFdinfoDir
        | BuiltinNode::ProcPidDir
        | BuiltinNode::ProcPidFdDir
        | BuiltinNode::ProcPidFdinfoDir
        | BuiltinNode::ProcNetDir
        | BuiltinNode::ProcSysDir
        | BuiltinNode::ProcSysFsDir
        | BuiltinNode::ProcSysFsMqueueDir
        | BuiltinNode::ProcSysKernelDir
        | BuiltinNode::ProcSysVmDir
        | BuiltinNode::ProcSysNetDir
        | BuiltinNode::ProcSysNetCoreDir
        | BuiltinNode::ProcSysNetIpv4Dir
        | BuiltinNode::ProcSysNetIpv6Dir
        | BuiltinNode::ProcSysNetIpv6ConfDir
        | BuiltinNode::ProcSysNetIpv6ConfAllDir
        | BuiltinNode::ProcSysNetIpv6ConfDefaultDir
        | BuiltinNode::DevDir
        | BuiltinNode::DevShm
        | BuiltinNode::DevMisc
        | BuiltinNode::TmpDir
        | BuiltinNode::VarDir
        | BuiltinNode::VarTmpDir
        | BuiltinNode::RunDir => Err(VfsError::NotRegularFile),
        BuiltinNode::DevFdLink
        | BuiltinNode::DevStdinLink
        | BuiltinNode::DevStdoutLink
        | BuiltinNode::DevStderrLink => Err(VfsError::NotRegularFile),
    })
}

// builtin_write 是 VFS 的辅助函数，负责 builtin write 相关的状态更新或结果计算。
pub fn builtin_write(file: OpenFileDescription, bytes: &[u8]) -> Option<Result<usize, VfsError>> {
    let node = BuiltinNode::from_inode(file.identity().inode())?;
    Some(match node {
        BuiltinNode::DevNull
        | BuiltinNode::DevZero
        | BuiltinNode::DevUrandom
        | BuiltinNode::DevRtc => Ok(bytes.len()),
        BuiltinNode::ProcSysFsMqueueQueuesMax
        | BuiltinNode::ProcSysFsMqueueMsgMax
        | BuiltinNode::ProcSysFsMqueueMsgsizeMax => write_proc_mqueue_sysctl_value(node, bytes),
        BuiltinNode::DevTty | BuiltinNode::DevConsole => Err(VfsError::UnsupportedPath),
        _ => Err(VfsError::UnsupportedPath),
    })
}

// 处理 builtin user output fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
pub fn builtin_user_output_fd(file: OpenFileDescription) -> Option<usize> {
    let node = BuiltinNode::from_inode(file.identity().inode())?;
    match node {
        BuiltinNode::DevTty | BuiltinNode::DevConsole => Some(1),
        _ => None,
    }
}

// stdio_terminal_ioctl 是 VFS 的辅助函数，负责 stdio terminal ioctl 相关的状态更新或结果计算。
pub fn stdio_terminal_ioctl(
    file: OpenFileDescription,
    request: usize,
) -> Option<Result<VfsIoctl, VfsError>> {
    if !is_stdio_terminal_description(file) {
        return None;
    }
    Some(match request & LINUX_IOCTL_REQUEST_MASK {
        TIOCGWINSZ_REQUEST => Ok(VfsIoctl::TerminalWindowSize),
        _ => Err(VfsError::UnsupportedPath),
    })
}

// builtin_ioctl 是 VFS 的辅助函数，负责 builtin ioctl 相关的状态更新或结果计算。
pub fn builtin_ioctl(
    file: OpenFileDescription,
    request: usize,
) -> Option<Result<VfsIoctl, VfsError>> {
    let node = BuiltinNode::from_inode(file.identity().inode())?;
    Some(match (node, request & LINUX_IOCTL_REQUEST_MASK) {
        (BuiltinNode::DevRtc, RTC_RD_TIME_REQUEST) => Ok(VfsIoctl::RtcReadTime),
        (BuiltinNode::DevTty | BuiltinNode::DevConsole, TIOCGWINSZ_REQUEST) => {
            Ok(VfsIoctl::TerminalWindowSize)
        }
        _ => Err(VfsError::UnsupportedPath),
    })
}

// 判断 is stdio terminal description 是否成立，让调用方在产生副作用前先做条件分支。
fn is_stdio_terminal_description(file: OpenFileDescription) -> bool {
    if file.user_output_fd().is_some() {
        return true;
    }
    matches!(file.identity().kind(), VfsNodeKind::CharacterDevice)
        && file.identity().inode() == 0
        && file.readable()
        && !file.writable()
}

// builtin_dir_entry_at 是 VFS 的辅助函数，负责 builtin dir entry at 相关的状态更新或结果计算。
pub fn builtin_dir_entry_at(
    file: OpenFileDescription,
    offset: u64,
) -> Option<Result<Option<VfsDirEntry>, VfsError>> {
    let node = BuiltinNode::from_inode(file.identity().inode())?;
    Some(match node {
        BuiltinNode::ProcDir => proc_root_dir_entry(offset),
        BuiltinNode::ProcSelfDir => proc_pid_dir_entry(offset),
        BuiltinNode::ProcPidDir if proc_pid_dir_is_current(file) => proc_pid_dir_entry(offset),
        BuiltinNode::ProcPidDir => proc_numeric_pid_dir_entry(offset),
        BuiltinNode::ProcSelfFdDir | BuiltinNode::ProcPidFdDir => Ok(None),
        BuiltinNode::ProcSelfFdinfoDir | BuiltinNode::ProcPidFdinfoDir => Ok(None),
        BuiltinNode::ProcNetDir => builtin_dir_entry(
            offset,
            &[
                (b"dev" as &[u8], VfsDirEntryKind::RegularFile),
                (b"route" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp" as &[u8], VfsDirEntryKind::RegularFile),
                (b"udp" as &[u8], VfsDirEntryKind::RegularFile),
                (b"raw" as &[u8], VfsDirEntryKind::RegularFile),
                (b"if_inet6" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp6" as &[u8], VfsDirEntryKind::RegularFile),
                (b"udp6" as &[u8], VfsDirEntryKind::RegularFile),
                (b"raw6" as &[u8], VfsDirEntryKind::RegularFile),
                (b"unix" as &[u8], VfsDirEntryKind::RegularFile),
                (b"snmp" as &[u8], VfsDirEntryKind::RegularFile),
                (b"netstat" as &[u8], VfsDirEntryKind::RegularFile),
                (b"sockstat" as &[u8], VfsDirEntryKind::RegularFile),
                (b"sockstat6" as &[u8], VfsDirEntryKind::RegularFile),
                (b"protocols" as &[u8], VfsDirEntryKind::RegularFile),
            ],
        ),
        BuiltinNode::ProcSysDir => builtin_dir_entry(
            offset,
            &[
                (b"fs" as &[u8], VfsDirEntryKind::Directory),
                (b"kernel" as &[u8], VfsDirEntryKind::Directory),
                (b"net" as &[u8], VfsDirEntryKind::Directory),
                (b"vm" as &[u8], VfsDirEntryKind::Directory),
            ],
        ),
        BuiltinNode::ProcSysFsDir => {
            builtin_dir_entry(offset, &[(b"mqueue" as &[u8], VfsDirEntryKind::Directory)])
        }
        BuiltinNode::ProcSysFsMqueueDir => builtin_dir_entry(
            offset,
            &[
                (b"queues_max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"msg_max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"msgsize_max" as &[u8], VfsDirEntryKind::RegularFile),
            ],
        ),
        BuiltinNode::ProcSysKernelDir => builtin_dir_entry(
            offset,
            &[
                (b"ostype" as &[u8], VfsDirEntryKind::RegularFile),
                (b"osrelease" as &[u8], VfsDirEntryKind::RegularFile),
                (b"version" as &[u8], VfsDirEntryKind::RegularFile),
                (b"hostname" as &[u8], VfsDirEntryKind::RegularFile),
                (b"domainname" as &[u8], VfsDirEntryKind::RegularFile),
                (b"pid_max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"threads-max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"randomize_va_space" as &[u8], VfsDirEntryKind::RegularFile),
                (b"panic" as &[u8], VfsDirEntryKind::RegularFile),
                (b"ngroups_max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"cap_last_cap" as &[u8], VfsDirEntryKind::RegularFile),
            ],
        ),
        BuiltinNode::ProcSysVmDir => builtin_dir_entry(
            offset,
            &[
                (b"overcommit_memory" as &[u8], VfsDirEntryKind::RegularFile),
                (b"max_map_count" as &[u8], VfsDirEntryKind::RegularFile),
                (b"mmap_min_addr" as &[u8], VfsDirEntryKind::RegularFile),
                (b"swappiness" as &[u8], VfsDirEntryKind::RegularFile),
                (
                    b"dirty_background_ratio" as &[u8],
                    VfsDirEntryKind::RegularFile,
                ),
                (b"dirty_ratio" as &[u8], VfsDirEntryKind::RegularFile),
            ],
        ),
        BuiltinNode::ProcSysNetDir => builtin_dir_entry(
            offset,
            &[
                (b"core" as &[u8], VfsDirEntryKind::Directory),
                (b"ipv4" as &[u8], VfsDirEntryKind::Directory),
                (b"ipv6" as &[u8], VfsDirEntryKind::Directory),
            ],
        ),
        BuiltinNode::ProcSysNetCoreDir => builtin_dir_entry(
            offset,
            &[
                (b"somaxconn" as &[u8], VfsDirEntryKind::RegularFile),
                (b"rmem_default" as &[u8], VfsDirEntryKind::RegularFile),
                (b"rmem_max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"wmem_default" as &[u8], VfsDirEntryKind::RegularFile),
                (b"wmem_max" as &[u8], VfsDirEntryKind::RegularFile),
                (b"netdev_max_backlog" as &[u8], VfsDirEntryKind::RegularFile),
            ],
        ),
        BuiltinNode::ProcSysNetIpv4Dir => builtin_dir_entry(
            offset,
            &[
                (b"ip_forward" as &[u8], VfsDirEntryKind::RegularFile),
                (
                    b"ip_local_port_range" as &[u8],
                    VfsDirEntryKind::RegularFile,
                ),
                (b"tcp_syncookies" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp_fin_timeout" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp_keepalive_time" as &[u8], VfsDirEntryKind::RegularFile),
                (
                    b"tcp_keepalive_intvl" as &[u8],
                    VfsDirEntryKind::RegularFile,
                ),
                (
                    b"tcp_keepalive_probes" as &[u8],
                    VfsDirEntryKind::RegularFile,
                ),
                (b"tcp_syn_retries" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp_synack_retries" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp_retries1" as &[u8], VfsDirEntryKind::RegularFile),
                (b"tcp_retries2" as &[u8], VfsDirEntryKind::RegularFile),
                (
                    b"tcp_congestion_control" as &[u8],
                    VfsDirEntryKind::RegularFile,
                ),
            ],
        ),
        BuiltinNode::ProcSysNetIpv6Dir => {
            builtin_dir_entry(offset, &[(b"conf" as &[u8], VfsDirEntryKind::Directory)])
        }
        BuiltinNode::ProcSysNetIpv6ConfDir => builtin_dir_entry(
            offset,
            &[
                (b"all" as &[u8], VfsDirEntryKind::Directory),
                (b"default" as &[u8], VfsDirEntryKind::Directory),
            ],
        ),
        BuiltinNode::ProcSysNetIpv6ConfAllDir | BuiltinNode::ProcSysNetIpv6ConfDefaultDir => {
            builtin_dir_entry(
                offset,
                &[
                    (b"disable_ipv6" as &[u8], VfsDirEntryKind::RegularFile),
                    (b"forwarding" as &[u8], VfsDirEntryKind::RegularFile),
                ],
            )
        }
        BuiltinNode::DevDir => builtin_dir_entry(
            offset,
            &[
                (b"null" as &[u8], VfsDirEntryKind::CharacterDevice),
                (b"zero" as &[u8], VfsDirEntryKind::CharacterDevice),
                (b"tty" as &[u8], VfsDirEntryKind::CharacterDevice),
                (b"console" as &[u8], VfsDirEntryKind::CharacterDevice),
                (b"urandom" as &[u8], VfsDirEntryKind::CharacterDevice),
                (b"fd" as &[u8], VfsDirEntryKind::Symlink),
                (b"stdin" as &[u8], VfsDirEntryKind::Symlink),
                (b"stdout" as &[u8], VfsDirEntryKind::Symlink),
                (b"stderr" as &[u8], VfsDirEntryKind::Symlink),
                (b"misc" as &[u8], VfsDirEntryKind::Directory),
                (b"shm" as &[u8], VfsDirEntryKind::Directory),
            ],
        ),
        BuiltinNode::DevShm
        | BuiltinNode::TmpDir
        | BuiltinNode::VarTmpDir
        | BuiltinNode::RunDir => Ok(None),
        BuiltinNode::VarDir => {
            builtin_dir_entry(offset, &[(b"tmp" as &[u8], VfsDirEntryKind::Directory)])
        }
        BuiltinNode::DevMisc => builtin_dir_entry(
            offset,
            &[(b"rtc" as &[u8], VfsDirEntryKind::CharacterDevice)],
        ),
        _ => Err(VfsError::DirectoryExpected),
    })
}
