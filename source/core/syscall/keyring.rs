use super::*;

// KEY_SLOT_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_SLOT_CAPACITY: usize = 96;
// KEY_TYPE_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_TYPE_BYTES: usize = 32;
// KEY_DESC_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_DESC_BYTES: usize = 64;
// KEY_PAYLOAD_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_PAYLOAD_BYTES: usize = 128;
// KEYRING_MEMBER_CAPACITY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYRING_MEMBER_CAPACITY: usize = 48;
// SPECIAL_KEYRING_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
const SPECIAL_KEYRING_COUNT: usize = 5;
// FIRST_DYNAMIC_KEY_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FIRST_DYNAMIC_KEY_ID: usize = 100;

// KEY_KIND_NONE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_KIND_NONE: usize = 0;
// KEY_KIND_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_KIND_KEYRING: usize = 1;
// KEY_KIND_USER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_KIND_USER: usize = 2;

// SPECIAL_THREAD_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPECIAL_THREAD_KEYRING: usize = 0;
// SPECIAL_PROCESS_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPECIAL_PROCESS_KEYRING: usize = 1;
// SPECIAL_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPECIAL_SESSION_KEYRING: usize = 2;
// SPECIAL_USER_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPECIAL_USER_KEYRING: usize = 3;
// SPECIAL_USER_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const SPECIAL_USER_SESSION_KEYRING: usize = 4;

// KEY_SPEC_THREAD_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_SPEC_THREAD_KEYRING: isize = -1;
// KEY_SPEC_PROCESS_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_SPEC_PROCESS_KEYRING: isize = -2;
// KEY_SPEC_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_SPEC_SESSION_KEYRING: isize = -3;
// KEY_SPEC_USER_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_SPEC_USER_KEYRING: isize = -4;
// KEY_SPEC_USER_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_SPEC_USER_SESSION_KEYRING: isize = -5;

// KEY_REQKEY_DEFL_DEFAULT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_REQKEY_DEFL_DEFAULT: usize = 0;
// KEY_REQKEY_DEFL_THREAD_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_REQKEY_DEFL_THREAD_KEYRING: usize = 1;
// KEY_REQKEY_DEFL_PROCESS_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_REQKEY_DEFL_PROCESS_KEYRING: usize = 2;
// KEY_REQKEY_DEFL_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_REQKEY_DEFL_SESSION_KEYRING: usize = 3;
// KEY_REQKEY_DEFL_USER_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_REQKEY_DEFL_USER_KEYRING: usize = 4;
// KEY_REQKEY_DEFL_USER_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_REQKEY_DEFL_USER_SESSION_KEYRING: usize = 5;

// KEYCTL_GET_KEYRING_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_GET_KEYRING_ID: usize = 0;
// KEYCTL_JOIN_SESSION_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_JOIN_SESSION_KEYRING: usize = 1;
// KEYCTL_UPDATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_UPDATE: usize = 2;
// KEYCTL_REVOKE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_REVOKE: usize = 3;
// KEYCTL_SETPERM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_SETPERM: usize = 5;
// KEYCTL_DESCRIBE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_DESCRIBE: usize = 6;
// KEYCTL_CLEAR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_CLEAR: usize = 7;
// KEYCTL_UNLINK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_UNLINK: usize = 9;
// KEYCTL_SEARCH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_SEARCH: usize = 10;
// KEYCTL_READ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_READ: usize = 11;
// KEYCTL_SET_REQKEY_KEYRING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_SET_REQKEY_KEYRING: usize = 14;
// KEYCTL_SET_TIMEOUT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_SET_TIMEOUT: usize = 15;
// KEYCTL_INVALIDATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEYCTL_INVALIDATE: usize = 21;

// KEY_POS_VIEW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_VIEW: usize = 0x0100_0000;
// KEY_POS_READ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_READ: usize = 0x0200_0000;
// KEY_POS_WRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_WRITE: usize = 0x0400_0000;
// KEY_POS_SEARCH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_SEARCH: usize = 0x0800_0000;
// KEY_POS_LINK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_LINK: usize = 0x1000_0000;
// KEY_POS_SETATTR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_SETATTR: usize = 0x2000_0000;
// KEY_POS_ALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_POS_ALL: usize =
    KEY_POS_VIEW | KEY_POS_READ | KEY_POS_WRITE | KEY_POS_SEARCH | KEY_POS_LINK | KEY_POS_SETATTR;
// KEY_USR_ALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_USR_ALL: usize = 0x003f_0000;
// KEY_DEFAULT_PERM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const KEY_DEFAULT_PERM: usize = KEY_POS_ALL | KEY_USR_ALL;

// NEXT_KEY_ID 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static NEXT_KEY_ID: AtomicUsize = AtomicUsize::new(FIRST_DYNAMIC_KEY_ID);
// REQUEST_KEY_DEFAULT 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static REQUEST_KEY_DEFAULT: AtomicUsize = AtomicUsize::new(KEY_REQKEY_DEFL_DEFAULT);
// SPECIAL_KEYRINGS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static SPECIAL_KEYRINGS: [KeyringSlot; SPECIAL_KEYRING_COUNT] =
    [const { KeyringSlot::new(KEY_DEFAULT_PERM) }; SPECIAL_KEYRING_COUNT];
// KEY_SLOTS 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static KEY_SLOTS: [KeySlot; KEY_SLOT_CAPACITY] = [const { KeySlot::empty() }; KEY_SLOT_CAPACITY];

// sys_add_key 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_add_key<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    let mut key_type = [0u8; KEY_TYPE_BYTES];
    let mut description = [0u8; KEY_DESC_BYTES];
    let key_type_len = match read_key_string(memory, frame.arg(0), &mut key_type) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let description_len = match read_key_string(memory, frame.arg(1), &mut description) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let payload_ptr = frame.arg(2);
    let payload_len = frame.arg(3);
    if payload_len != 0 && payload_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    if payload_len > KEY_PAYLOAD_BYTES {
        return SyscallError::Invalid.errno();
    }

    let destination = match resolve_keyring(frame.arg(4)) {
        Ok(keyring) => keyring,
        Err(error) => return error.errno(),
    };
    if !keyring_allows(destination, KEY_POS_WRITE | KEY_POS_LINK) {
        return SyscallError::PermissionDenied.errno();
    }

    let mut payload = [0u8; KEY_PAYLOAD_BYTES];
    if payload_len != 0 && copy_from_user(memory, payload_ptr, &mut payload[..payload_len]).is_err()
    {
        return SyscallError::Fault.errno();
    }

    let kind = if bytes_eq(&key_type[..key_type_len], b"keyring") {
        KEY_KIND_KEYRING
    } else {
        KEY_KIND_USER
    };
    let key_id = match allocate_key(
        kind,
        &key_type[..key_type_len],
        &description[..description_len],
        &payload[..payload_len],
    ) {
        Ok(key_id) => key_id,
        Err(error) => return error.errno(),
    };
    match keyring_add_member(destination, key_id) {
        Ok(()) => key_id as isize,
        Err(error) => error.errno(),
    }
}

// sys_request_key 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_request_key<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    let mut key_type = [0u8; KEY_TYPE_BYTES];
    let mut description = [0u8; KEY_DESC_BYTES];
    let key_type_len = match read_key_string(memory, frame.arg(0), &mut key_type) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let description_len = match read_key_string(memory, frame.arg(1), &mut description) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };

    match find_key(&key_type[..key_type_len], &description[..description_len]) {
        Some(index) => match key_state(index) {
            Ok(()) => KEY_SLOTS[index].key_id.load(Ordering::Acquire) as isize,
            Err(error) => error.errno(),
        },
        None => request_missing_key(frame.arg(2), frame.arg(3)),
    }
}

// sys_keyctl 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
pub(super) fn sys_keyctl<R: UserMemoryReader + UserMemoryWriter>(
    frame: SyscallFrame,
    memory: &R,
) -> isize {
    match frame.arg(0) {
        KEYCTL_GET_KEYRING_ID => sys_keyctl_get_keyring_id(frame),
        KEYCTL_JOIN_SESSION_KEYRING => sys_keyctl_join_session_keyring(),
        KEYCTL_UPDATE => sys_keyctl_update(frame, memory),
        KEYCTL_REVOKE | KEYCTL_INVALIDATE => sys_keyctl_revoke(frame),
        KEYCTL_SETPERM => sys_keyctl_setperm(frame),
        KEYCTL_DESCRIBE => sys_keyctl_describe(frame, memory),
        KEYCTL_CLEAR => sys_keyctl_clear(frame),
        KEYCTL_UNLINK => sys_keyctl_unlink(frame),
        KEYCTL_SEARCH => sys_keyctl_search(frame, memory),
        KEYCTL_READ => sys_keyctl_read(frame, memory),
        KEYCTL_SET_REQKEY_KEYRING => sys_keyctl_set_reqkey_keyring(frame),
        KEYCTL_SET_TIMEOUT => sys_keyctl_set_timeout(frame),
        _ => SyscallError::Invalid.errno(),
    }
}

// sys_keyctl_get_keyring_id 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_get_keyring_id(frame: SyscallFrame) -> isize {
    match resolve_keyring(frame.arg(1)) {
        Ok(keyring) => keyring_id(keyring) as isize,
        Err(error) => {
            if frame.arg(2) == 0 {
                error.errno()
            } else {
                SyscallError::NoKey.errno()
            }
        }
    }
}

// sys_keyctl_join_session_keyring 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_join_session_keyring() -> isize {
    SPECIAL_KEYRINGS[SPECIAL_SESSION_KEYRING].clear();
    SPECIAL_KEYRINGS[SPECIAL_SESSION_KEYRING].set_perm(KEY_DEFAULT_PERM);
    REQUEST_KEY_DEFAULT.store(KEY_REQKEY_DEFL_SESSION_KEYRING, Ordering::Release);
    keyring_id(KeyringRef::Special(SPECIAL_SESSION_KEYRING)) as isize
}

// sys_keyctl_update 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_update<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    let index = match find_key_index(frame.arg(1)) {
        Some(index) => index,
        None => return SyscallError::NoKey.errno(),
    };
    let payload_ptr = frame.arg(2);
    let payload_len = frame.arg(3);
    if payload_len > KEY_PAYLOAD_BYTES {
        return SyscallError::Invalid.errno();
    }
    if payload_len != 0 && payload_ptr == 0 {
        return SyscallError::Fault.errno();
    }
    let mut payload = [0u8; KEY_PAYLOAD_BYTES];
    if payload_len != 0 && copy_from_user(memory, payload_ptr, &mut payload[..payload_len]).is_err()
    {
        return SyscallError::Fault.errno();
    }
    KEY_SLOTS[index].store_payload(&payload[..payload_len]);
    0
}

// sys_keyctl_revoke 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_revoke(frame: SyscallFrame) -> isize {
    let key = match resolve_key(frame.arg(1)) {
        Some(key) => key,
        None => return SyscallError::NoKey.errno(),
    };
    set_revoked(key);
    0
}

// sys_keyctl_setperm 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_setperm(frame: SyscallFrame) -> isize {
    let permission = frame.arg(2);
    match resolve_key(frame.arg(1)) {
        Some(KeyRef::Special(index)) => {
            SPECIAL_KEYRINGS[index].set_perm(permission);
            0
        }
        Some(KeyRef::Slot(index)) => {
            KEY_SLOTS[index].perm.store(permission, Ordering::Release);
            0
        }
        None => SyscallError::NoKey.errno(),
    }
}

// sys_keyctl_describe 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_describe<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let key = match resolve_key(frame.arg(1)) {
        Some(key) => key,
        None => return SyscallError::NoKey.errno(),
    };
    let mut buffer = [0u8; 160];
    let len = describe_key(key, &mut buffer);
    copy_keyctl_buffer(memory, frame.arg(2), frame.arg(3), &buffer[..len])
}

// sys_keyctl_clear 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_clear(frame: SyscallFrame) -> isize {
    let keyring = match resolve_keyring(frame.arg(1)) {
        Ok(keyring) => keyring,
        Err(error) => return error.errno(),
    };
    clear_keyring(keyring);
    0
}

// sys_keyctl_unlink 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_unlink(frame: SyscallFrame) -> isize {
    let key_id = signed_key_id(frame.arg(1));
    if key_id <= 0 {
        return SyscallError::NoKey.errno();
    }
    let keyring = match resolve_keyring(frame.arg(2)) {
        Ok(keyring) => keyring,
        Err(error) => return error.errno(),
    };
    keyring_remove_member(keyring, key_id as usize);
    0
}

// sys_keyctl_search 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_search<R: UserMemoryReader>(frame: SyscallFrame, memory: &R) -> isize {
    let keyring = match resolve_keyring(frame.arg(1)) {
        Ok(keyring) => keyring,
        Err(error) => return error.errno(),
    };
    if !keyring_allows(keyring, KEY_POS_SEARCH) {
        return SyscallError::PermissionDenied.errno();
    }

    let mut key_type = [0u8; KEY_TYPE_BYTES];
    let mut description = [0u8; KEY_DESC_BYTES];
    let key_type_len = match read_key_string(memory, frame.arg(2), &mut key_type) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };
    let description_len = match read_key_string(memory, frame.arg(3), &mut description) {
        Ok(len) => len,
        Err(error) => return error.errno(),
    };

    let index = match find_key_in_ring(
        keyring,
        &key_type[..key_type_len],
        &description[..description_len],
    ) {
        Some(index) => index,
        None => return SyscallError::NoKey.errno(),
    };
    match key_state(index) {
        Ok(()) => KEY_SLOTS[index].key_id.load(Ordering::Acquire) as isize,
        Err(error) => error.errno(),
    }
}

// sys_keyctl_read 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_read<W: UserMemoryWriter>(frame: SyscallFrame, memory: &W) -> isize {
    let key = match resolve_key(frame.arg(1)) {
        Some(key) => key,
        None => return SyscallError::NoKey.errno(),
    };
    match key {
        KeyRef::Special(index) => read_keyring_members(memory, frame.arg(2), frame.arg(3), index),
        KeyRef::Slot(index) => {
            if KEY_SLOTS[index].kind.load(Ordering::Acquire) == KEY_KIND_KEYRING {
                read_dynamic_keyring_members(memory, frame.arg(2), frame.arg(3), index)
            } else {
                read_key_payload(memory, frame.arg(2), frame.arg(3), index)
            }
        }
    }
}

// sys_keyctl_set_reqkey_keyring 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_set_reqkey_keyring(frame: SyscallFrame) -> isize {
    match frame.arg(1) {
        KEY_REQKEY_DEFL_DEFAULT
        | KEY_REQKEY_DEFL_THREAD_KEYRING
        | KEY_REQKEY_DEFL_PROCESS_KEYRING
        | KEY_REQKEY_DEFL_SESSION_KEYRING
        | KEY_REQKEY_DEFL_USER_KEYRING
        | KEY_REQKEY_DEFL_USER_SESSION_KEYRING => {
            REQUEST_KEY_DEFAULT.store(frame.arg(1), Ordering::Release);
            0
        }
        _ => SyscallError::Invalid.errno(),
    }
}

// sys_keyctl_set_timeout 负责解析系统调用参数、访问内核资源并返回 Linux errno 语义。
fn sys_keyctl_set_timeout(frame: SyscallFrame) -> isize {
    let index = match find_key_index(frame.arg(1)) {
        Some(index) => index,
        None => return SyscallError::NoKey.errno(),
    };
    let seconds = frame.arg(2);
    let expires = if seconds == 0 {
        0
    } else {
        current_monotonic_micros().saturating_add(seconds.saturating_mul(1_000_000))
    };
    KEY_SLOTS[index]
        .expires_at
        .store(expires, Ordering::Release);
    0
}

// request_missing_key 是 系统调用兼容层 的辅助函数，负责 request missing key 相关的状态更新或结果计算。
fn request_missing_key(callout_ptr: usize, destination_arg: usize) -> isize {
    if callout_ptr == 0 {
        return SyscallError::NoKey.errno();
    }
    let destination = match request_destination_keyring(destination_arg) {
        Ok(keyring) => keyring,
        Err(error) => return error.errno(),
    };
    if keyring_allows(destination, KEY_POS_WRITE | KEY_POS_LINK) {
        SyscallError::NoKey.errno()
    } else {
        SyscallError::PermissionDenied.errno()
    }
}

// request_destination_keyring 是 系统调用兼容层 的辅助函数，负责 request destination keyring 相关的状态更新或结果计算。
fn request_destination_keyring(raw: usize) -> Result<KeyringRef, SyscallError> {
    let signed = signed_key_id(raw);
    if signed != 0 {
        return resolve_keyring(raw);
    }
    match REQUEST_KEY_DEFAULT.load(Ordering::Acquire) {
        KEY_REQKEY_DEFL_THREAD_KEYRING => Ok(KeyringRef::Special(SPECIAL_THREAD_KEYRING)),
        KEY_REQKEY_DEFL_PROCESS_KEYRING => Ok(KeyringRef::Special(SPECIAL_PROCESS_KEYRING)),
        KEY_REQKEY_DEFL_SESSION_KEYRING => Ok(KeyringRef::Special(SPECIAL_SESSION_KEYRING)),
        KEY_REQKEY_DEFL_USER_KEYRING => Ok(KeyringRef::Special(SPECIAL_USER_KEYRING)),
        KEY_REQKEY_DEFL_USER_SESSION_KEYRING => {
            Ok(KeyringRef::Special(SPECIAL_USER_SESSION_KEYRING))
        }
        _ => Ok(KeyringRef::Special(SPECIAL_THREAD_KEYRING)),
    }
}

// 读取 key string，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_key_string<R: UserMemoryReader>(
    memory: &R,
    ptr: usize,
    out: &mut [u8],
) -> Result<usize, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let len = copy_user_c_string(memory, ptr, out)?;
    if len == 0 {
        return Err(SyscallError::Invalid);
    }
    Ok(len)
}

// allocate_key 是 系统调用兼容层 的辅助函数，负责 allocate key 相关的状态更新或结果计算。
fn allocate_key(
    kind: usize,
    key_type: &[u8],
    description: &[u8],
    payload: &[u8],
) -> Result<usize, SyscallError> {
    let index = free_key_slot().ok_or(SyscallError::NoMemory)?;
    let key_id = NEXT_KEY_ID.fetch_add(1, Ordering::AcqRel);
    KEY_SLOTS[index].store(key_id, kind, key_type, description, payload);
    Ok(key_id)
}

// 释放 key slot 持有的资源，避免页帧、fd 槽位或等待节点泄漏。
fn free_key_slot() -> Option<usize> {
    let mut index = 0usize;
    while index < KEY_SLOT_CAPACITY {
        if KEY_SLOTS[index]
            .used
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// 把 key 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_key(key_type: &[u8], description: &[u8]) -> Option<usize> {
    let mut index = 0usize;
    while index < KEY_SLOT_CAPACITY {
        if KEY_SLOTS[index].used.load(Ordering::Acquire) != 0
            && KEY_SLOTS[index].matches(key_type, description)
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// 把 key in ring 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_key_in_ring(keyring: KeyringRef, key_type: &[u8], description: &[u8]) -> Option<usize> {
    let count = keyring_member_count(keyring);
    let mut member = 0usize;
    while member < count {
        let key_id = keyring_member_at(keyring, member);
        if let Some(index) = find_key_index_by_id(key_id) {
            if KEY_SLOTS[index].matches(key_type, description) {
                return Some(index);
            }
        }
        member += 1;
    }
    None
}

// 把 key index 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_key_index(raw: usize) -> Option<usize> {
    let signed = signed_key_id(raw);
    if signed <= 0 {
        None
    } else {
        find_key_index_by_id(signed as usize)
    }
}

// 把 key index by id 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn find_key_index_by_id(key_id: usize) -> Option<usize> {
    let mut index = 0usize;
    while index < KEY_SLOT_CAPACITY {
        if KEY_SLOTS[index].used.load(Ordering::Acquire) != 0
            && KEY_SLOTS[index].key_id.load(Ordering::Acquire) == key_id
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

// key_state 是 系统调用兼容层 的辅助函数，负责 key state 相关的状态更新或结果计算。
fn key_state(index: usize) -> Result<(), SyscallError> {
    if KEY_SLOTS[index].revoked.load(Ordering::Acquire) != 0 {
        return Err(SyscallError::KeyRevoked);
    }
    let expires = KEY_SLOTS[index].expires_at.load(Ordering::Acquire);
    if expires != 0 && current_monotonic_micros() >= expires {
        return Err(SyscallError::KeyExpired);
    }
    Ok(())
}

// KeyRef 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy)]
enum KeyRef {
    Special(usize),
    Slot(usize),
}

// KeyringRef 列出系统调用兼容层的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy)]
enum KeyringRef {
    Special(usize),
    Slot(usize),
}

// 把 key 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn resolve_key(raw: usize) -> Option<KeyRef> {
    let signed = signed_key_id(raw);
    special_keyring_index(signed)
        .map(KeyRef::Special)
        .or_else(|| find_key_index(raw).map(KeyRef::Slot))
}

// 把 keyring 中的外部标识解析成 系统调用兼容层 可以操作的内部对象。
fn resolve_keyring(raw: usize) -> Result<KeyringRef, SyscallError> {
    let signed = signed_key_id(raw);
    if let Some(index) = special_keyring_index(signed) {
        return Ok(KeyringRef::Special(index));
    }
    if signed <= 0 {
        return Err(SyscallError::NoKey);
    }
    let index = find_key_index_by_id(signed as usize).ok_or(SyscallError::NoKey)?;
    if KEY_SLOTS[index].kind.load(Ordering::Acquire) == KEY_KIND_KEYRING {
        Ok(KeyringRef::Slot(index))
    } else {
        Err(SyscallError::NoKey)
    }
}

// special_keyring_index 是 系统调用兼容层 的辅助函数，负责 special keyring index 相关的状态更新或结果计算。
fn special_keyring_index(signed: isize) -> Option<usize> {
    match signed {
        KEY_SPEC_THREAD_KEYRING => Some(SPECIAL_THREAD_KEYRING),
        KEY_SPEC_PROCESS_KEYRING => Some(SPECIAL_PROCESS_KEYRING),
        KEY_SPEC_SESSION_KEYRING => Some(SPECIAL_SESSION_KEYRING),
        KEY_SPEC_USER_KEYRING => Some(SPECIAL_USER_KEYRING),
        KEY_SPEC_USER_SESSION_KEYRING => Some(SPECIAL_USER_SESSION_KEYRING),
        1 => Some(SPECIAL_THREAD_KEYRING),
        2 => Some(SPECIAL_PROCESS_KEYRING),
        3 => Some(SPECIAL_SESSION_KEYRING),
        4 => Some(SPECIAL_USER_KEYRING),
        5 => Some(SPECIAL_USER_SESSION_KEYRING),
        _ => None,
    }
}

// signed_key_id 是 系统调用兼容层 的辅助函数，负责 signed key id 相关的状态更新或结果计算。
fn signed_key_id(raw: usize) -> isize {
    raw as isize
}

// keyring_id 是 系统调用兼容层 的辅助函数，负责 keyring id 相关的状态更新或结果计算。
fn keyring_id(keyring: KeyringRef) -> usize {
    match keyring {
        KeyringRef::Special(index) => index + 1,
        KeyringRef::Slot(index) => KEY_SLOTS[index].key_id.load(Ordering::Acquire),
    }
}

// keyring_allows 是 系统调用兼容层 的辅助函数，负责 keyring allows 相关的状态更新或结果计算。
fn keyring_allows(keyring: KeyringRef, mask: usize) -> bool {
    keyring_perm(keyring) & mask == mask
}

// keyring_perm 是 系统调用兼容层 的辅助函数，负责 keyring perm 相关的状态更新或结果计算。
fn keyring_perm(keyring: KeyringRef) -> usize {
    match keyring {
        KeyringRef::Special(index) => SPECIAL_KEYRINGS[index].perm.load(Ordering::Acquire),
        KeyringRef::Slot(index) => KEY_SLOTS[index].perm.load(Ordering::Acquire),
    }
}

// keyring_member_count 是 系统调用兼容层 的辅助函数，负责 keyring member count 相关的状态更新或结果计算。
fn keyring_member_count(keyring: KeyringRef) -> usize {
    match keyring {
        KeyringRef::Special(index) => SPECIAL_KEYRINGS[index].member_count.load(Ordering::Acquire),
        KeyringRef::Slot(index) => KEY_SLOTS[index].member_count.load(Ordering::Acquire),
    }
}

// keyring_member_at 是 系统调用兼容层 的辅助函数，负责 keyring member at 相关的状态更新或结果计算。
fn keyring_member_at(keyring: KeyringRef, member: usize) -> usize {
    match keyring {
        KeyringRef::Special(index) => {
            SPECIAL_KEYRINGS[index].members[member].load(Ordering::Acquire)
        }
        KeyringRef::Slot(index) => KEY_SLOTS[index].members[member].load(Ordering::Acquire),
    }
}

// keyring_add_member 是 系统调用兼容层 的辅助函数，负责 keyring add member 相关的状态更新或结果计算。
fn keyring_add_member(keyring: KeyringRef, key_id: usize) -> Result<(), SyscallError> {
    let count = keyring_member_count(keyring);
    if count >= KEYRING_MEMBER_CAPACITY {
        return Err(SyscallError::NoSpace);
    }
    match keyring {
        KeyringRef::Special(index) => {
            SPECIAL_KEYRINGS[index].members[count].store(key_id, Ordering::Release);
            SPECIAL_KEYRINGS[index]
                .member_count
                .store(count + 1, Ordering::Release);
        }
        KeyringRef::Slot(index) => {
            KEY_SLOTS[index].members[count].store(key_id, Ordering::Release);
            KEY_SLOTS[index]
                .member_count
                .store(count + 1, Ordering::Release);
        }
    }
    Ok(())
}

// keyring_remove_member 是 系统调用兼容层 的辅助函数，负责 keyring remove member 相关的状态更新或结果计算。
fn keyring_remove_member(keyring: KeyringRef, key_id: usize) {
    let count = keyring_member_count(keyring);
    let mut write = 0usize;
    let mut read = 0usize;
    while read < count {
        let value = keyring_member_at(keyring, read);
        if value != key_id {
            set_keyring_member_at(keyring, write, value);
            write += 1;
        }
        read += 1;
    }
    set_keyring_member_count(keyring, write);
}

// set_keyring_member_at 是 系统调用兼容层 的辅助函数，负责 set keyring member at 相关的状态更新或结果计算。
fn set_keyring_member_at(keyring: KeyringRef, member: usize, key_id: usize) {
    match keyring {
        KeyringRef::Special(index) => {
            SPECIAL_KEYRINGS[index].members[member].store(key_id, Ordering::Release)
        }
        KeyringRef::Slot(index) => {
            KEY_SLOTS[index].members[member].store(key_id, Ordering::Release)
        }
    }
}

// set_keyring_member_count 是 系统调用兼容层 的辅助函数，负责 set keyring member count 相关的状态更新或结果计算。
fn set_keyring_member_count(keyring: KeyringRef, count: usize) {
    match keyring {
        KeyringRef::Special(index) => SPECIAL_KEYRINGS[index]
            .member_count
            .store(count, Ordering::Release),
        KeyringRef::Slot(index) => KEY_SLOTS[index]
            .member_count
            .store(count, Ordering::Release),
    }
}

// clear_keyring 是 系统调用兼容层 的辅助函数，负责 clear keyring 相关的状态更新或结果计算。
fn clear_keyring(keyring: KeyringRef) {
    match keyring {
        KeyringRef::Special(index) => SPECIAL_KEYRINGS[index].clear(),
        KeyringRef::Slot(index) => KEY_SLOTS[index].clear_members(),
    }
}

// set_revoked 是 系统调用兼容层 的辅助函数，负责 set revoked 相关的状态更新或结果计算。
fn set_revoked(key: KeyRef) {
    match key {
        KeyRef::Special(index) => SPECIAL_KEYRINGS[index].revoked.store(1, Ordering::Release),
        KeyRef::Slot(index) => KEY_SLOTS[index].revoked.store(1, Ordering::Release),
    }
}

// 读取 keyring members，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_keyring_members<W: UserMemoryWriter>(
    memory: &W,
    buffer: usize,
    buflen: usize,
    index: usize,
) -> isize {
    read_member_list(memory, buffer, buflen, KeyringRef::Special(index))
}

// 读取 dynamic keyring members，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_dynamic_keyring_members<W: UserMemoryWriter>(
    memory: &W,
    buffer: usize,
    buflen: usize,
    index: usize,
) -> isize {
    read_member_list(memory, buffer, buflen, KeyringRef::Slot(index))
}

// 读取 member list，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_member_list<W: UserMemoryWriter>(
    memory: &W,
    buffer: usize,
    buflen: usize,
    keyring: KeyringRef,
) -> isize {
    let required = keyring_member_count(keyring) * core::mem::size_of::<i32>();
    if buffer == 0 || buflen == 0 {
        return required as isize;
    }
    let write_count = min_usize(
        keyring_member_count(keyring),
        buflen / core::mem::size_of::<i32>(),
    );
    let mut index = 0usize;
    while index < write_count {
        let key_id = keyring_member_at(keyring, index) as i32;
        let target = match buffer.checked_add(index * core::mem::size_of::<i32>()) {
            Some(target) => target,
            None => return SyscallError::Fault.errno(),
        };
        if copy_to_user(memory, target, &key_id.to_le_bytes()).is_err() {
            return SyscallError::Fault.errno();
        }
        index += 1;
    }
    required as isize
}

// 读取 key payload，并在结果进入系统调用兼容层前完成边界和格式检查。
fn read_key_payload<W: UserMemoryWriter>(
    memory: &W,
    buffer: usize,
    buflen: usize,
    index: usize,
) -> isize {
    match key_state(index) {
        Ok(()) => {}
        Err(error) => return error.errno(),
    }
    let payload_len = KEY_SLOTS[index].payload_len.load(Ordering::Acquire);
    if buffer == 0 || buflen == 0 {
        return payload_len as isize;
    }
    let copy_len = min_usize(payload_len, buflen);
    let mut offset = 0usize;
    while offset < copy_len {
        let value = KEY_SLOTS[index].payload[offset].load(Ordering::Acquire) as u8;
        if copy_to_user(memory, buffer + offset, &[value]).is_err() {
            return SyscallError::Fault.errno();
        }
        offset += 1;
    }
    payload_len as isize
}

// 在用户空间和内核缓冲之间复制 keyctl buffer，所有访问都经过地址边界校验。
fn copy_keyctl_buffer<W: UserMemoryWriter>(
    memory: &W,
    buffer: usize,
    buflen: usize,
    data: &[u8],
) -> isize {
    let required = data.len();
    if buffer == 0 || buflen == 0 {
        return required as isize;
    }
    let copy_len = min_usize(required, buflen);
    if copy_to_user(memory, buffer, &data[..copy_len]).is_err() {
        SyscallError::Fault.errno()
    } else {
        required as isize
    }
}

// describe_key 是 系统调用兼容层 的辅助函数，负责 describe key 相关的状态更新或结果计算。
fn describe_key(key: KeyRef, out: &mut [u8]) -> usize {
    let mut len = 0usize;
    match key {
        KeyRef::Special(index) => {
            push_bytes(out, &mut len, b"keyring;0;0;");
            push_hex_u32(
                out,
                &mut len,
                SPECIAL_KEYRINGS[index].perm.load(Ordering::Acquire) as u32,
            );
            push_bytes(out, &mut len, b";special");
        }
        KeyRef::Slot(index) => {
            let type_len = KEY_SLOTS[index].type_len.load(Ordering::Acquire);
            let desc_len = KEY_SLOTS[index].desc_len.load(Ordering::Acquire);
            let mut key_type = [0u8; KEY_TYPE_BYTES];
            let mut desc = [0u8; KEY_DESC_BYTES];
            KEY_SLOTS[index].load_type(&mut key_type[..type_len]);
            KEY_SLOTS[index].load_description(&mut desc[..desc_len]);
            push_bytes(out, &mut len, &key_type[..type_len]);
            push_bytes(out, &mut len, b";0;0;");
            push_hex_u32(
                out,
                &mut len,
                KEY_SLOTS[index].perm.load(Ordering::Acquire) as u32,
            );
            push_bytes(out, &mut len, b";");
            push_bytes(out, &mut len, &desc[..desc_len]);
        }
    }
    push_byte(out, &mut len, 0);
    len
}

// 把 bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
fn push_bytes(out: &mut [u8], len: &mut usize, data: &[u8]) {
    let mut index = 0usize;
    while index < data.len() && *len < out.len() {
        out[*len] = data[index];
        *len += 1;
        index += 1;
    }
}

// 把 byte 加入当前状态集合，并同步维护长度、索引或等待关系。
fn push_byte(out: &mut [u8], len: &mut usize, value: u8) {
    if *len < out.len() {
        out[*len] = value;
        *len += 1;
    }
}

// 把 hex u32 加入当前状态集合，并同步维护长度、索引或等待关系。
fn push_hex_u32(out: &mut [u8], len: &mut usize, value: u32) {
    let mut shift = 28u32;
    loop {
        let nibble = ((value >> shift) & 0xf) as u8;
        let digit = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        };
        push_byte(out, len, digit);
        if shift == 0 {
            break;
        }
        shift -= 4;
    }
}

// bytes_eq 是 系统调用兼容层 的辅助函数，负责 bytes eq 相关的状态更新或结果计算。
fn bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0usize;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

// KeyringSlot 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
struct KeyringSlot {
    member_count: AtomicUsize,
    members: [AtomicUsize; KEYRING_MEMBER_CAPACITY],
    perm: AtomicUsize,
    revoked: AtomicUsize,
}

// 集中实现 KeyringSlot 的方法，确保字段不变量只在类型内部被维护。
impl KeyringSlot {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(permission: usize) -> Self {
        Self {
            member_count: AtomicUsize::new(0),
            members: [const { AtomicUsize::new(0) }; KEYRING_MEMBER_CAPACITY],
            perm: AtomicUsize::new(permission),
            revoked: AtomicUsize::new(0),
        }
    }

    // clear 是 系统调用兼容层 的辅助函数，负责 clear 相关的状态更新或结果计算。
    fn clear(&self) {
        self.member_count.store(0, Ordering::Release);
        self.revoked.store(0, Ordering::Release);
    }

    // set_perm 是 系统调用兼容层 的辅助函数，负责 set perm 相关的状态更新或结果计算。
    fn set_perm(&self, permission: usize) {
        self.perm.store(permission, Ordering::Release);
    }
}

// KeySlot 是 系统调用兼容层 的状态载体，字段组合表达需要一起维护的不变量。
struct KeySlot {
    used: AtomicUsize,
    key_id: AtomicUsize,
    kind: AtomicUsize,
    type_len: AtomicUsize,
    desc_len: AtomicUsize,
    payload_len: AtomicUsize,
    key_type: [AtomicUsize; KEY_TYPE_BYTES],
    description: [AtomicUsize; KEY_DESC_BYTES],
    payload: [AtomicUsize; KEY_PAYLOAD_BYTES],
    member_count: AtomicUsize,
    members: [AtomicUsize; KEYRING_MEMBER_CAPACITY],
    perm: AtomicUsize,
    revoked: AtomicUsize,
    expires_at: AtomicUsize,
}

// 集中实现 KeySlot 的方法，确保字段不变量只在类型内部被维护。
impl KeySlot {
    // 构造 系统调用兼容层 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            used: AtomicUsize::new(0),
            key_id: AtomicUsize::new(0),
            kind: AtomicUsize::new(KEY_KIND_NONE),
            type_len: AtomicUsize::new(0),
            desc_len: AtomicUsize::new(0),
            payload_len: AtomicUsize::new(0),
            key_type: [const { AtomicUsize::new(0) }; KEY_TYPE_BYTES],
            description: [const { AtomicUsize::new(0) }; KEY_DESC_BYTES],
            payload: [const { AtomicUsize::new(0) }; KEY_PAYLOAD_BYTES],
            member_count: AtomicUsize::new(0),
            members: [const { AtomicUsize::new(0) }; KEYRING_MEMBER_CAPACITY],
            perm: AtomicUsize::new(KEY_DEFAULT_PERM),
            revoked: AtomicUsize::new(0),
            expires_at: AtomicUsize::new(0),
        }
    }

    // store 是 系统调用兼容层 的辅助函数，负责 store 相关的状态更新或结果计算。
    fn store(
        &self,
        key_id: usize,
        kind: usize,
        key_type: &[u8],
        description: &[u8],
        payload: &[u8],
    ) {
        self.key_id.store(key_id, Ordering::Release);
        self.kind.store(kind, Ordering::Release);
        self.store_bytes(&self.key_type, key_type);
        self.store_bytes(&self.description, description);
        self.store_bytes(&self.payload, payload);
        self.type_len.store(key_type.len(), Ordering::Release);
        self.desc_len.store(description.len(), Ordering::Release);
        self.payload_len.store(payload.len(), Ordering::Release);
        self.member_count.store(0, Ordering::Release);
        self.perm.store(KEY_DEFAULT_PERM, Ordering::Release);
        self.revoked.store(0, Ordering::Release);
        self.expires_at.store(0, Ordering::Release);
    }

    // 写入 payload，同时集中处理短写、地址错误或输出失败。
    fn store_payload(&self, payload: &[u8]) {
        self.store_bytes(&self.payload, payload);
        self.payload_len.store(payload.len(), Ordering::Release);
    }

    // 写入 bytes，同时集中处理短写、地址错误或输出失败。
    fn store_bytes(&self, target: &[AtomicUsize], bytes: &[u8]) {
        let mut index = 0usize;
        while index < target.len() {
            let value = if index < bytes.len() {
                bytes[index] as usize
            } else {
                0
            };
            target[index].store(value, Ordering::Release);
            index += 1;
        }
    }

    // matches 是 系统调用兼容层 的辅助函数，负责 matches 相关的状态更新或结果计算。
    fn matches(&self, key_type: &[u8], description: &[u8]) -> bool {
        let type_len = self.type_len.load(Ordering::Acquire);
        let desc_len = self.desc_len.load(Ordering::Acquire);
        if type_len != key_type.len() || desc_len != description.len() {
            return false;
        }
        bytes_match(&self.key_type, key_type) && bytes_match(&self.description, description)
    }

    // 读取 type，并在结果进入系统调用兼容层前完成边界和格式检查。
    fn load_type(&self, out: &mut [u8]) {
        load_bytes(&self.key_type, out);
    }

    // 读取 description，并在结果进入系统调用兼容层前完成边界和格式检查。
    fn load_description(&self, out: &mut [u8]) {
        load_bytes(&self.description, out);
    }

    // clear_members 是 系统调用兼容层 的辅助函数，负责 clear members 相关的状态更新或结果计算。
    fn clear_members(&self) {
        self.member_count.store(0, Ordering::Release);
    }
}

// bytes_match 是 系统调用兼容层 的辅助函数，负责 bytes match 相关的状态更新或结果计算。
fn bytes_match(stored: &[AtomicUsize], bytes: &[u8]) -> bool {
    let mut index = 0usize;
    while index < bytes.len() {
        if stored[index].load(Ordering::Acquire) as u8 != bytes[index] {
            return false;
        }
        index += 1;
    }
    true
}

// 读取 bytes，并在结果进入系统调用兼容层前完成边界和格式检查。
fn load_bytes(stored: &[AtomicUsize], out: &mut [u8]) {
    let mut index = 0usize;
    while index < out.len() {
        out[index] = stored[index].load(Ordering::Acquire) as u8;
        index += 1;
    }
}

// 引入 tests 子模块，将tests 相关逻辑从当前入口拆开。
#[cfg(test)]
mod tests {
    use super::*;

    // keyring_request_reports_revoked_and_expired_keys 是 系统调用兼容层 的辅助函数，负责 keyring request reports revoked and expired keys 相关的状态更新或结果计算。
    #[test]
    fn keyring_request_reports_revoked_and_expired_keys() {
        reset_key_state_for_test();
        let active = allocate_key(KEY_KIND_KEYRING, b"keyring", b"ltp-key", &[]).unwrap();
        keyring_add_member(KeyringRef::Special(SPECIAL_THREAD_KEYRING), active).unwrap();
        assert_eq!(find_key(b"keyring", b"ltp-key").is_some(), true);

        let revoked = allocate_key(KEY_KIND_KEYRING, b"keyring", b"ltp-revoked", &[]).unwrap();
        let revoked_index = find_key_index_by_id(revoked).unwrap();
        KEY_SLOTS[revoked_index].revoked.store(1, Ordering::Release);
        assert_eq!(key_state(revoked_index), Err(SyscallError::KeyRevoked));

        let expired = allocate_key(KEY_KIND_KEYRING, b"keyring", b"ltp-expired", &[]).unwrap();
        let expired_index = find_key_index_by_id(expired).unwrap();
        crate::core::time::sync_monotonic_micros(10);
        KEY_SLOTS[expired_index]
            .expires_at
            .store(1, Ordering::Release);
        assert_eq!(key_state(expired_index), Err(SyscallError::KeyExpired));
    }

    // reset_key_state_for_test 是 系统调用兼容层 的辅助函数，负责 reset key state for test 相关的状态更新或结果计算。
    fn reset_key_state_for_test() {
        let mut ring = 0usize;
        while ring < SPECIAL_KEYRING_COUNT {
            SPECIAL_KEYRINGS[ring].clear();
            SPECIAL_KEYRINGS[ring].set_perm(KEY_DEFAULT_PERM);
            ring += 1;
        }
        let mut index = 0usize;
        while index < KEY_SLOT_CAPACITY {
            KEY_SLOTS[index].used.store(0, Ordering::Release);
            KEY_SLOTS[index].key_id.store(0, Ordering::Release);
            KEY_SLOTS[index]
                .kind
                .store(KEY_KIND_NONE, Ordering::Release);
            KEY_SLOTS[index].revoked.store(0, Ordering::Release);
            KEY_SLOTS[index].expires_at.store(0, Ordering::Release);
            index += 1;
        }
        NEXT_KEY_ID.store(FIRST_DYNAMIC_KEY_ID, Ordering::Release);
        REQUEST_KEY_DEFAULT.store(KEY_REQKEY_DEFL_DEFAULT, Ordering::Release);
    }
}
