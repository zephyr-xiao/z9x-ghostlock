/* iQOO Z9x (V2353A / PD2353) — SM6450 骁龙 6 Gen 1, kernel 5.10.246-gki
 * Android 14 / OriginOS 4, SPL 2026-06-01, bootloader locked.
 *
 * 偏移量来自设备上已提取的 z9x.bin（由 ghostlock-extract 从 boot.img 解析，
 * 与 /proc/slabinfo 实测的 task_struct=5056 / mm_struct=960 吻合）。
 * kimage_text_base 用 5.10 标准值 0xffffffc008000000（VA_BITS=39）。
 *
 * W1(SELinux) 只需要 off_selinux_enforcing；ashmem/configfs 那批是 W2/W3 的，
 * 暂填 0（对应逻辑会走 fallback 或跳过 UMH）。
 *
 * mcast_waiter_off 来自 PD2353 14.0.14.21 全量 OTA 的 boot.img 反汇编
 * （g13957c4256ba；与设备 g f078fbf46bfa 的 rt_mutex 函数尺寸/全局符号
 * 完全一致）：futex A = S-0x330，native MCAST B = S-0x390 → A = B+0x60。
 */

OFFSETS_ENTRY("5.10.246-gki-gf078fbf46bfa",
  .kernel_phys_load=0xA8000000,
  .phys_offset=0x80000000,
  STRUCT_OFFSETS_5_10,
  .mcast_waiter_off=0x60,
  .kimage_text_base=0xffffffc008000000ULL,
  .fops_ioctl=0x50, .fops_compat_ioctl=0x58, .fops_mmap=0x60,
  /* 全局符号偏移（相对 _text，来自 z9x.bin） */
  .off_init_task=0x02AFC080,
  .off_init_cred=0x02B110F0,
  .off_empty_zero_page=0x02D3D000,
  .off_root_task_group=0x02D43100,
  .off_selinux_enforcing=0x02ED0318,
  .off_selinux_blob_sizes=0x025DF5F0,
  .off_security_hook_heads=0x025DEF58,
  .off_slide_nfulnl_logger=0x02AF1558,
  .off_slide_loggers_0_1=0x02AF1490,
  .off_slide_boot_id=0x02EEF78D,
  /* __hyp_bss_start..__hyp_bss_end（0x2000 字节，普通手机不跑 KVM VM，
   * 运行期保持全零）；GLK_ZEROLOCK 用它当 fake lock。 */
  .off_hyp_bss=0x02D3A000,
  /* W2/W3 用到的，暂无数据，填 0（走 fallback / 跳过 UMH） */
  .off_init_uts_ns=0,
  .off_kptr_restrict=0,
  .off_kmalloc_caches=0,
  .off_anon_pipe_buf_ops=0,
  .off_ashmem_misc_fops=0,
  .off_ashmem_fops=0,
  .off_ashmem_ioctl=0, .off_ashmem_compat_ioctl=0, .off_ashmem_mmap=0,
  .off_ashmem_open=0, .off_ashmem_release=0, .off_ashmem_show_fdinfo=0,
  .off_configfs_read_iter=0, .off_configfs_bin_write_iter=0,
  .off_copy_splice_read=0, .off_noop_llseek=0,
  .off_cap_capable_active=0,
  .off_system_unbound_wq=0,
  .off_call_usermodehelper_exec_work=0,
),
