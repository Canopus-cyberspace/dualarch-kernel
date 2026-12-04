//! Per-process Linux credential state and transition rules.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::core::scheduler::EDF_TASK_CAPACITY;

// CREDENTIAL_SLOT_CAPACITY 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const CREDENTIAL_SLOT_CAPACITY: usize = EDF_TASK_CAPACITY;
// EMPTY_PID 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const EMPTY_PID: usize = 0;
// CAP_DAC_READ_SEARCH 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_DAC_READ_SEARCH: usize = 2;
// CAP_KILL 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_KILL: usize = 5;
// CAP_SETPCAP 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_SETPCAP: usize = 8;
// CAP_SYS_CHROOT 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_SYS_CHROOT: usize = 18;
// CAP_SYS_PTRACE 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_SYS_PTRACE: usize = 19;
// CAP_SYS_TIME 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_SYS_TIME: usize = 25;
// CAP_MKNOD 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const CAP_MKNOD: usize = 27;
// LINUX_CAP_LAST_CAP 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const LINUX_CAP_LAST_CAP: usize = 40;
// PROCESS_CAPABILITY_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const PROCESS_CAPABILITY_MASK: u64 = (1u64 << (LINUX_CAP_LAST_CAP + 1)) - 1;

// CREDENTIAL_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static CREDENTIAL_SLOTS: [CredentialSlot; CREDENTIAL_SLOT_CAPACITY] =
    [const { CredentialSlot::empty() }; CREDENTIAL_SLOT_CAPACITY];

// ProcessCredentials 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessCredentials {
    real_uid: u32,
    effective_uid: u32,
    saved_uid: u32,
    filesystem_uid: u32,
    real_gid: u32,
    effective_gid: u32,
    saved_gid: u32,
    filesystem_gid: u32,
    effective_capabilities: u64,
    permitted_capabilities: u64,
    inheritable_capabilities: u64,
}

// 集中实现 ProcessCredentials 的方法，确保字段不变量只在类型内部被维护。
impl ProcessCredentials {
    // 构造 任务模型 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn root() -> Self {
        Self {
            real_uid: 0,
            effective_uid: 0,
            saved_uid: 0,
            filesystem_uid: 0,
            real_gid: 0,
            effective_gid: 0,
            saved_gid: 0,
            filesystem_gid: 0,
            effective_capabilities: PROCESS_CAPABILITY_MASK,
            permitted_capabilities: PROCESS_CAPABILITY_MASK,
            inheritable_capabilities: 0,
        }
    }

    // 返回 real uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn real_uid(self) -> u32 {
        self.real_uid
    }

    // 返回 effective uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn effective_uid(self) -> u32 {
        self.effective_uid
    }

    // 返回 saved uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn saved_uid(self) -> u32 {
        self.saved_uid
    }

    // 返回 filesystem uid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn filesystem_uid(self) -> u32 {
        self.filesystem_uid
    }

    // 返回 real gid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn real_gid(self) -> u32 {
        self.real_gid
    }

    // 返回 effective gid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn effective_gid(self) -> u32 {
        self.effective_gid
    }

    // 返回 saved gid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn saved_gid(self) -> u32 {
        self.saved_gid
    }

    // 返回 filesystem gid 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn filesystem_gid(self) -> u32 {
        self.filesystem_gid
    }

    // 返回 effective capabilities 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn effective_capabilities(self) -> u64 {
        self.effective_capabilities
    }

    // 返回 permitted capabilities 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn permitted_capabilities(self) -> u64 {
        self.permitted_capabilities
    }

    // 返回 inheritable capabilities 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn inheritable_capabilities(self) -> u64 {
        self.inheritable_capabilities
    }

    // 判断 has effective capability 是否成立，让调用方在产生副作用前先做条件分支。
    pub const fn has_effective_capability(self, capability: usize) -> bool {
        capability <= LINUX_CAP_LAST_CAP && self.effective_capabilities & (1u64 << capability) != 0
    }

    // set_uid 是 任务模型 的辅助函数，负责 set uid 相关的状态更新或结果计算。
    pub fn set_uid(self, uid: u32) -> Result<Self, CredentialChangeError> {
        if self.effective_uid == 0 {
            return Ok(Self {
                real_uid: uid,
                effective_uid: uid,
                saved_uid: uid,
                filesystem_uid: uid,
                ..self
            });
        }
        if uid != self.real_uid && uid != self.saved_uid {
            return Err(CredentialChangeError::PermissionDenied);
        }
        Ok(Self {
            effective_uid: uid,
            filesystem_uid: uid,
            ..self
        })
    }

    // set_gid 是 任务模型 的辅助函数，负责 set gid 相关的状态更新或结果计算。
    pub fn set_gid(self, gid: u32) -> Result<Self, CredentialChangeError> {
        if self.effective_uid == 0 {
            return Ok(Self {
                real_gid: gid,
                effective_gid: gid,
                saved_gid: gid,
                filesystem_gid: gid,
                ..self
            });
        }
        if gid != self.real_gid && gid != self.saved_gid {
            return Err(CredentialChangeError::PermissionDenied);
        }
        Ok(Self {
            effective_gid: gid,
            filesystem_gid: gid,
            ..self
        })
    }

    // set_capability_sets 是 任务模型 的辅助函数，负责 set capability sets 相关的状态更新或结果计算。
    pub fn set_capability_sets(
        self,
        effective: u64,
        permitted: u64,
        inheritable: u64,
    ) -> Result<Self, CredentialChangeError> {
        if effective & !permitted != 0 {
            return Err(CredentialChangeError::PermissionDenied);
        }
        let can_expand = self.effective_uid == 0 || self.has_effective_capability(CAP_SETPCAP);
        if !can_expand
            && (permitted & !self.permitted_capabilities != 0
                || inheritable & !(self.permitted_capabilities | self.inheritable_capabilities)
                    != 0)
        {
            return Err(CredentialChangeError::PermissionDenied);
        }
        Ok(Self {
            effective_capabilities: effective,
            permitted_capabilities: permitted,
            inheritable_capabilities: inheritable,
            ..self
        })
    }

    // set_reuid 是 任务模型 的辅助函数，负责 set reuid 相关的状态更新或结果计算。
    pub fn set_reuid(
        self,
        real: Option<u32>,
        effective: Option<u32>,
    ) -> Result<Self, CredentialChangeError> {
        if self.effective_uid != 0 {
            if real.is_some_and(|uid| uid != self.real_uid && uid != self.effective_uid)
                || effective.is_some_and(|uid| {
                    uid != self.real_uid && uid != self.effective_uid && uid != self.saved_uid
                })
            {
                return Err(CredentialChangeError::PermissionDenied);
            }
        }
        let real_uid = real.unwrap_or(self.real_uid);
        let effective_uid = effective.unwrap_or(self.effective_uid);
        let saved_uid = if real.is_some() || effective.is_some_and(|uid| uid != self.real_uid) {
            effective_uid
        } else {
            self.saved_uid
        };
        Ok(Self {
            real_uid,
            effective_uid,
            saved_uid,
            filesystem_uid: effective_uid,
            ..self
        })
    }

    // set_regid 是 任务模型 的辅助函数，负责 set regid 相关的状态更新或结果计算。
    pub fn set_regid(
        self,
        real: Option<u32>,
        effective: Option<u32>,
    ) -> Result<Self, CredentialChangeError> {
        if self.effective_uid != 0 {
            if real.is_some_and(|gid| gid != self.real_gid && gid != self.effective_gid)
                || effective.is_some_and(|gid| {
                    gid != self.real_gid && gid != self.effective_gid && gid != self.saved_gid
                })
            {
                return Err(CredentialChangeError::PermissionDenied);
            }
        }
        let real_gid = real.unwrap_or(self.real_gid);
        let effective_gid = effective.unwrap_or(self.effective_gid);
        let saved_gid = if real.is_some() || effective.is_some_and(|gid| gid != self.real_gid) {
            effective_gid
        } else {
            self.saved_gid
        };
        Ok(Self {
            real_gid,
            effective_gid,
            saved_gid,
            filesystem_gid: effective_gid,
            ..self
        })
    }

    // set_resuid 是 任务模型 的辅助函数，负责 set resuid 相关的状态更新或结果计算。
    pub fn set_resuid(
        self,
        real: Option<u32>,
        effective: Option<u32>,
        saved: Option<u32>,
    ) -> Result<Self, CredentialChangeError> {
        if self.effective_uid != 0
            && [real, effective, saved]
                .into_iter()
                .flatten()
                .any(|uid| !self.uid_matches(uid))
        {
            return Err(CredentialChangeError::PermissionDenied);
        }
        let effective_uid = effective.unwrap_or(self.effective_uid);
        Ok(Self {
            real_uid: real.unwrap_or(self.real_uid),
            effective_uid,
            saved_uid: saved.unwrap_or(self.saved_uid),
            filesystem_uid: effective_uid,
            ..self
        })
    }

    // set_resgid 是 任务模型 的辅助函数，负责 set resgid 相关的状态更新或结果计算。
    pub fn set_resgid(
        self,
        real: Option<u32>,
        effective: Option<u32>,
        saved: Option<u32>,
    ) -> Result<Self, CredentialChangeError> {
        if self.effective_uid != 0
            && [real, effective, saved]
                .into_iter()
                .flatten()
                .any(|gid| !self.gid_matches(gid))
        {
            return Err(CredentialChangeError::PermissionDenied);
        }
        let effective_gid = effective.unwrap_or(self.effective_gid);
        Ok(Self {
            real_gid: real.unwrap_or(self.real_gid),
            effective_gid,
            saved_gid: saved.unwrap_or(self.saved_gid),
            filesystem_gid: effective_gid,
            ..self
        })
    }

    // set_fsuid 是 任务模型 的辅助函数，负责 set fsuid 相关的状态更新或结果计算。
    pub fn set_fsuid(self, uid: u32) -> Self {
        if self.effective_uid == 0 || self.uid_matches(uid) || uid == self.filesystem_uid {
            Self {
                filesystem_uid: uid,
                ..self
            }
        } else {
            self
        }
    }

    // set_fsgid 是 任务模型 的辅助函数，负责 set fsgid 相关的状态更新或结果计算。
    pub fn set_fsgid(self, gid: u32) -> Self {
        if self.effective_uid == 0 || self.gid_matches(gid) || gid == self.filesystem_gid {
            Self {
                filesystem_gid: gid,
                ..self
            }
        } else {
            self
        }
    }

    // uid_matches 是 任务模型 的辅助函数，负责 uid matches 相关的状态更新或结果计算。
    const fn uid_matches(self, uid: u32) -> bool {
        uid == self.real_uid || uid == self.effective_uid || uid == self.saved_uid
    }

    // gid_matches 是 任务模型 的辅助函数，负责 gid matches 相关的状态更新或结果计算。
    const fn gid_matches(self, gid: u32) -> bool {
        gid == self.real_gid || gid == self.effective_gid || gid == self.saved_gid
    }
}

// CredentialChangeError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialChangeError {
    PermissionDenied,
}

// credentials_for_process 是 任务模型 的辅助函数，负责 credentials for process 相关的状态更新或结果计算。
pub fn credentials_for_process(pid: usize) -> ProcessCredentials {
    credential_slot(pid)
        .map(|slot| CREDENTIAL_SLOTS[slot].load())
        .unwrap_or_else(ProcessCredentials::root)
}

// replace_process_credentials 是 任务模型 的辅助函数，负责 replace process credentials 相关的状态更新或结果计算。
pub fn replace_process_credentials(pid: usize, credentials: ProcessCredentials) -> bool {
    if pid == EMPTY_PID {
        return false;
    }
    let slot = match credential_slot(pid) {
        Some(slot) => slot,
        None => match free_credential_slot() {
            Some(slot) => slot,
            None => return false,
        },
    };
    CREDENTIAL_SLOTS[slot].store(credentials);
    CREDENTIAL_SLOTS[slot].pid.store(pid, Ordering::Release);
    true
}

// inherit_process_credentials 是 任务模型 的辅助函数，负责 inherit process credentials 相关的状态更新或结果计算。
pub fn inherit_process_credentials(parent_pid: usize, child_pid: usize) -> bool {
    replace_process_credentials(child_pid, credentials_for_process(parent_pid))
}

// clear_process_credentials 是 任务模型 的辅助函数，负责 clear process credentials 相关的状态更新或结果计算。
pub fn clear_process_credentials(pid: usize) {
    if let Some(slot) = credential_slot(pid) {
        CREDENTIAL_SLOTS[slot].clear();
    }
}

// CredentialSlot 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
struct CredentialSlot {
    pid: AtomicUsize,
    real_uid: AtomicUsize,
    effective_uid: AtomicUsize,
    saved_uid: AtomicUsize,
    filesystem_uid: AtomicUsize,
    real_gid: AtomicUsize,
    effective_gid: AtomicUsize,
    saved_gid: AtomicUsize,
    filesystem_gid: AtomicUsize,
    effective_capabilities: AtomicUsize,
    permitted_capabilities: AtomicUsize,
    inheritable_capabilities: AtomicUsize,
}

// 集中实现 CredentialSlot 的方法，确保字段不变量只在类型内部被维护。
impl CredentialSlot {
    // 构造 任务模型 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            pid: AtomicUsize::new(EMPTY_PID),
            real_uid: AtomicUsize::new(0),
            effective_uid: AtomicUsize::new(0),
            saved_uid: AtomicUsize::new(0),
            filesystem_uid: AtomicUsize::new(0),
            real_gid: AtomicUsize::new(0),
            effective_gid: AtomicUsize::new(0),
            saved_gid: AtomicUsize::new(0),
            filesystem_gid: AtomicUsize::new(0),
            effective_capabilities: AtomicUsize::new(PROCESS_CAPABILITY_MASK as usize),
            permitted_capabilities: AtomicUsize::new(PROCESS_CAPABILITY_MASK as usize),
            inheritable_capabilities: AtomicUsize::new(0),
        }
    }

    // 返回 load 字段或派生状态，让调用方无需直接访问内部结构。
    fn load(&self) -> ProcessCredentials {
        ProcessCredentials {
            real_uid: self.real_uid.load(Ordering::Acquire) as u32,
            effective_uid: self.effective_uid.load(Ordering::Acquire) as u32,
            saved_uid: self.saved_uid.load(Ordering::Acquire) as u32,
            filesystem_uid: self.filesystem_uid.load(Ordering::Acquire) as u32,
            real_gid: self.real_gid.load(Ordering::Acquire) as u32,
            effective_gid: self.effective_gid.load(Ordering::Acquire) as u32,
            saved_gid: self.saved_gid.load(Ordering::Acquire) as u32,
            filesystem_gid: self.filesystem_gid.load(Ordering::Acquire) as u32,
            effective_capabilities: self.effective_capabilities.load(Ordering::Acquire) as u64,
            permitted_capabilities: self.permitted_capabilities.load(Ordering::Acquire) as u64,
            inheritable_capabilities: self.inheritable_capabilities.load(Ordering::Acquire) as u64,
        }
    }

    // store 是 任务模型 的辅助函数，负责 store 相关的状态更新或结果计算。
    fn store(&self, credentials: ProcessCredentials) {
        self.real_uid
            .store(credentials.real_uid as usize, Ordering::Release);
        self.effective_uid
            .store(credentials.effective_uid as usize, Ordering::Release);
        self.saved_uid
            .store(credentials.saved_uid as usize, Ordering::Release);
        self.filesystem_uid
            .store(credentials.filesystem_uid as usize, Ordering::Release);
        self.real_gid
            .store(credentials.real_gid as usize, Ordering::Release);
        self.effective_gid
            .store(credentials.effective_gid as usize, Ordering::Release);
        self.saved_gid
            .store(credentials.saved_gid as usize, Ordering::Release);
        self.filesystem_gid
            .store(credentials.filesystem_gid as usize, Ordering::Release);
        self.effective_capabilities.store(
            credentials.effective_capabilities as usize,
            Ordering::Release,
        );
        self.permitted_capabilities.store(
            credentials.permitted_capabilities as usize,
            Ordering::Release,
        );
        self.inheritable_capabilities.store(
            credentials.inheritable_capabilities as usize,
            Ordering::Release,
        );
    }

    // clear 是 任务模型 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&self) {
        self.store(ProcessCredentials::root());
        self.pid.store(EMPTY_PID, Ordering::Release);
    }
}

// credential_slot 是 任务模型 的辅助函数，负责 credential slot 相关的状态更新或结果计算。
fn credential_slot(pid: usize) -> Option<usize> {
    if pid == EMPTY_PID {
        return None;
    }
    let mut slot = 0usize;
    while slot < CREDENTIAL_SLOT_CAPACITY {
        if CREDENTIAL_SLOTS[slot].pid.load(Ordering::Acquire) == pid {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 释放 credential slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_credential_slot() -> Option<usize> {
    let mut slot = 0usize;
    while slot < CREDENTIAL_SLOT_CAPACITY {
        if CREDENTIAL_SLOTS[slot].pid.load(Ordering::Acquire) == EMPTY_PID {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // root_credentials_start_with_supported_capabilities 是 任务模型 的辅助函数，负责 root credentials start with supported capabilities 相关的状态更新或结果计算。
    #[test]
    fn root_credentials_start_with_supported_capabilities() {
        let credentials = ProcessCredentials::root();
        assert!(credentials.has_effective_capability(CAP_DAC_READ_SEARCH));
        assert!(credentials.has_effective_capability(CAP_SETPCAP));
        assert_eq!(
            credentials.permitted_capabilities(),
            PROCESS_CAPABILITY_MASK
        );
    }

    // capabilities_can_drop_and_restore_with_setpcap 是 任务模型 的辅助函数，负责 capabilities can drop and restore with setpcap 相关的状态更新或结果计算。
    #[test]
    fn capabilities_can_drop_and_restore_with_setpcap() {
        let credentials = ProcessCredentials::root();
        let without_dac = PROCESS_CAPABILITY_MASK & !(1u64 << CAP_DAC_READ_SEARCH);
        let dropped = credentials
            .set_capability_sets(without_dac, without_dac, 0)
            .unwrap();
        assert!(!dropped.has_effective_capability(CAP_DAC_READ_SEARCH));

        let restored = dropped
            .set_capability_sets(PROCESS_CAPABILITY_MASK, PROCESS_CAPABILITY_MASK, 0)
            .unwrap();
        assert!(restored.has_effective_capability(CAP_DAC_READ_SEARCH));
    }
}
