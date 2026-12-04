//! Shared task/process gateway.

// 引入 credentials 子模块，将credentials 相关逻辑从当前入口拆开。
pub mod credentials;
// 引入 process 子模块，将process 相关逻辑从当前入口拆开。
pub mod process;
// 引入 robust 子模块，将robust 相关逻辑从当前入口拆开。
pub mod robust;
// 引入 signal 子模块，将signal 相关逻辑从当前入口拆开。
pub mod signal;
// 引入 single 子模块，将single 相关逻辑从当前入口拆开。
pub mod single;
// 引入 user_entry 子模块，将user_entry 相关逻辑从当前入口拆开。
pub mod user_entry;

pub use credentials::{
    clear_process_credentials, credentials_for_process, inherit_process_credentials,
    replace_process_credentials, CredentialChangeError, ProcessCredentials, CAP_DAC_READ_SEARCH,
    CAP_KILL, CAP_MKNOD, CAP_SETPCAP, CAP_SYS_CHROOT, CAP_SYS_PTRACE, CAP_SYS_TIME,
    LINUX_CAP_LAST_CAP, PROCESS_CAPABILITY_MASK,
};
pub use process::{
    process_resource_limit, ChildWaitSelector, ExecCommitBlocker, ExitCode, ExitState, ForkRequest,
    ForkRequestError, MemoryPolicy, Pid, Process, ProcessState, ResourceLimit, ResourceLimitKind,
    RseqRegistration, DEFAULT_MEMORY_POLICY, DEFAULT_PERSONALITY, DEFAULT_PROCESS_COMM,
    DEFAULT_RESOURCE_LIMITS, DEFAULT_TIMER_SLACK_NS, RESOURCE_LIMIT_KIND_COUNT, TASK_COMM_LEN,
};
pub use robust::cleanup_thread_exit_futexes;
pub use signal::{
    signal_effect, signal_exit_code, signal_is_valid, validate_mutable_signal, QueuedSignalInfo,
    SignalAction, SignalActionError, SignalDelivery, SignalDeliveryError, SignalEffect,
    SignalMaskError, SignalStack, SignalStackError, SignalState, MINSIGSTKSZ,
    QUEUED_SIGNAL_INFO_BYTES, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SIGALRM, SIGCHLD,
    SIGNAL_ACTION_SLOT_COUNT, SIGNAL_COUNT, SIGPIPE, SIGSEGV, SIG_BLOCK, SIG_IGN, SIG_SETMASK,
    SIG_UNBLOCK, SS_DISABLE, SS_ONSTACK,
};
pub use single::{
    single_abort_child, single_abort_signal_delivery, single_apply_signal,
    single_apply_signal_info_to_pid, single_apply_signal_to_all_permitted,
    single_apply_signal_to_pid, single_apply_signal_to_process_group, single_begin_child,
    single_begin_signal_delivery, single_can_protect_user_vma, single_can_remove_user_vma,
    single_classify_user_page_fault, single_clear_child_tid, single_clear_shared_file_dirty_range,
    single_clear_shared_file_page_dirty, single_complete_signal_delivery, single_create_session,
    single_dumpable, single_enter_child, single_enter_parent, single_enter_pid,
    single_exec_identity_snapshot, single_exit_state, single_file_creation_mask,
    single_find_free_user_vma, single_has_child, single_heap_base, single_io_priority,
    single_is_active_child, single_live_proc_count, single_mark_child_sysvsem_group,
    single_mark_child_thread_group, single_mark_shared_file_page_dirty, single_memory_policy,
    single_mmap_cursor, single_move_user_vma_range, single_no_new_privs,
    single_parent_death_signal, single_parent_pid, single_parent_pid_of, single_peek_exited_child,
    single_personality, single_pid, single_priority, single_proc_count, single_proc_pid_at,
    single_proc_snapshot, single_process_comm, single_process_exited, single_process_group,
    single_process_in_group, single_program_break, single_protect_user_vma,
    single_queue_signal_to_pid, single_reap_exited_thread, single_record_exit,
    single_record_exit_group, single_register_user_shared_file_vma, single_register_user_vma,
    single_register_user_vma_with_backing, single_remove_user_vma,
    single_replace_file_creation_mask, single_replace_memory_policy, single_replace_personality,
    single_replace_process_comm, single_replace_resource_limit, single_replace_signal_action,
    single_replace_signal_mask, single_replace_signal_stack, single_replace_supplementary_groups,
    single_replace_user_shared_file_vma, single_replace_user_vma,
    single_replace_user_vma_with_backing, single_reset_signal_state_for_exec,
    single_resource_limit, single_restore_exec_identity, single_robust_list,
    single_rseq_registration, single_session, single_set_child_exit_signal, single_set_dumpable,
    single_set_io_priority, single_set_mmap_cursor, single_set_no_new_privs,
    single_set_parent_death_signal, single_set_priority, single_set_process_group,
    single_set_program_break, single_set_robust_list, single_set_rseq_registration,
    single_set_tid_address, single_set_timer_slack_ns, single_set_user_memory_state,
    single_set_user_memory_state_from_address_space, single_shared_file_page_dirty,
    single_should_reap_exited_thread, single_signal_action, single_signal_mask,
    single_signal_pending_mask, single_signal_process, single_signal_stack,
    single_supplementary_group_at, single_supplementary_group_count, single_sysvsem_group,
    single_sysvsem_group_has_live_peer, single_take_group_exit_resource_pid,
    single_take_pending_signal, single_take_pending_signal_info, single_thread_exit_futex_state,
    single_thread_group, single_timer_slack_ns, single_user_shared_file_vma_at,
    single_user_shared_file_vma_covers, single_user_vma_allows_zero_fill, single_user_vma_covers,
    single_user_vma_end_at, single_user_vma_map_snapshot, single_user_vma_mapped_bytes,
    single_user_vma_overlaps, single_user_vma_projected_bytes_after_move,
    single_user_vma_projected_bytes_after_register,
    single_user_vma_projected_bytes_after_register_shared_file,
    single_user_vma_projected_bytes_after_replace,
    single_user_vma_projected_bytes_after_replace_shared_file, single_user_vma_uniform_mapping,
    single_wait_for_child, ProcessControlError, SignalFanoutSummary, SingleExecIdentitySnapshot,
    SingleProcSnapshot, UserVmaMapEntry, UserVmaMapSnapshot,
};
pub use user_entry::{PendingUserEntry, UserEntrySpec, UserRegisterImage};
