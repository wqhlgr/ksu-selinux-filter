/*
 * selinux_filter.c - Lock-free native-passthrough SELinux context/access filter
 * Author: wqhlgr
 *
 * Targets official KernelSU (LKM / GKI) and derivatives (e.g. FinaSU) on arm64.
 * Hooks SELinux context-consuming kernel entry points via kprobes:
 *   - sel_write_context / sel_write_access / sel_write_create /
 *     sel_write_relabel / sel_write_user / sel_write_member
 *   - selinux_setprocattr (/proc/self/attr/{current,exec,fscreate,sockcreate,keycreate})
 *   - selinux_setselfattr (lsm_set_self_attr syscall on Linux 6.8+)
 *   - selinux_inode_setxattr (setxattr/lsetxattr/fsetxattr on "security.selinux")
 *
 * For app UIDs (uid % 100000 >= 10000, covering primary & multi-user/work
 * profiles as well as app_zygote), checks whether the already-copied kernel
 * buffer contains KernelSU/Magisk/APatch/su SELinux type tokens (:ksu:,
 * :ksu_file:, :magisk:, :magisk_file:, :apatch:, :apatch_file:, :su:, :su_file:).
 * If matched, rewrites the type token in-place to a syntactically valid
 * nonexistent type of identical length, then lets the unmodified native kernel
 * code execute and return -EINVAL.
 *
 * All other contexts pass through 100% untouched:
 *   - /sys/fs/selinux/status is never hooked (no mutex, no wchan leak)
 *   - sidtab_hash_stats, avc/cache_stats, access seqno, parsing & cross-MLS
 *     remain 100% native kernel behavior.
 */

#ifdef __KERNEL_STD_BUILD__
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/sched.h>
#define SF_STATIC static
#else
/* Standalone ABI-matched definitions for Android 17 GKI 6.18.21 arm64 */
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef unsigned long      size_t;

struct pt_regs {
    u64 regs[31];
    u64 sp;
    u64 pc;
    u64 pstate;
};

struct kprobe;
typedef int (*kprobe_pre_handler_t)(struct kprobe *, struct pt_regs *);

/* Exact 6.18.21 arm64 struct kprobe layout (size 0x78, verified from host KO):
 *   +0x30: const char *symbol_name
 *   +0x40: kprobe_pre_handler_t pre_handler
 */
struct kprobe {
    u8 _pad0[0x30];
    const char *symbol_name;
    u8 _pad1[0x08];
    kprobe_pre_handler_t pre_handler;
    u8 _pad2[0x78 - 0x48];
};

extern int register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);
extern int _printk(const char *fmt, ...);

static inline u32 get_current_uid_val(void)
{
    u64 task_ptr;
    const u8 *cred_ptr;
    u32 uid;

    /* Verified on GKI 6.18.21 arm64:
     *   sp_el0 -> struct task_struct *current
     *   current + 0x908 -> const struct cred *cred
     *   cred + 0x08 -> kuid_t uid
     */
    __asm__ volatile("mrs %0, sp_el0" : "=r"(task_ptr));
    if (!task_ptr)
        return 0;
    cred_ptr = *(const u8 * const *)(task_ptr + 0x908);
    if (!cred_ptr)
        return 0;
    uid = *(const u32 *)(cred_ptr + 0x08);
    return uid;
}
#define SF_STATIC
#endif

static inline int is_app_uid(void)
{
    u32 uid;
#ifdef __KERNEL_STD_BUILD__
    uid = from_kuid(&init_user_ns, current_uid());
#else
    uid = get_current_uid_val();
#endif
    return (uid % 100000U) >= 10000U;
}

static inline int is_token_delim(char c)
{
    return (c == ':' || c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r');
}

static inline int streq_sec_selinux(const char *s)
{
    static const char target[] = "security.selinux";
    size_t i;

    if (!s)
        return 0;
    for (i = 0; i < sizeof(target); i++) {
        if (s[i] != target[i])
            return 0;
    }
    return 1;
}

/* Match ":<tok>" followed by a SELinux context/field delimiter and rewrite in-place */
static int sanitize_token(char *buf, size_t len, const char *tok, const char *rep, size_t tlen)
{
    size_t i, j;
    int changed = 0;

    if (len < tlen + 1)
        return 0;

    for (i = 0; i + tlen < len; i++) {
        if (buf[i] != ':')
            continue;
        for (j = 0; j < tlen; j++) {
            if (buf[i + 1 + j] != tok[j])
                break;
        }
        if (j != tlen)
            continue;
        /* Check boundary after token */
        if (i + 1 + tlen < len && !is_token_delim(buf[i + 1 + tlen]))
            continue;
        for (j = 0; j < tlen; j++)
            buf[i + 1 + j] = rep[j];
        changed = 1;
    }
    return changed;
}

static int sanitize_selinux_buf(char *buf, size_t size)
{
    size_t len;
    int changed = 0;

    if (!buf || size == 0)
        return 0;
    if (size > 4096)
        size = 4096;

    /* Compute actual NUL-bounded length within [0, size] */
    for (len = 0; len < size && buf[len] != '\0'; len++)
        ;
    if (len < 4)
        return 0;

    /* Exact same-length replacements with syntactically valid nonexistent types */
    changed |= sanitize_token(buf, len, "ksu_file",    "zqx_file",    8);
    changed |= sanitize_token(buf, len, "ksu",         "zqx",         3);
    changed |= sanitize_token(buf, len, "magisk_file", "zqxmgs_file", 11);
    changed |= sanitize_token(buf, len, "magisk",      "zqxmgs",      6);
    changed |= sanitize_token(buf, len, "apatch_file", "zqxapc_file", 11);
    changed |= sanitize_token(buf, len, "apatch",      "zqxapc",      6);
    changed |= sanitize_token(buf, len, "su_file",     "zq_file",     7);
    changed |= sanitize_token(buf, len, "su",          "zq",          2);
    return changed;
}

/*
 * Handler 1: functions taking (arg0, char/void *buf, size_t size)
 *   - sel_write_context(struct file *file, char *buf, size_t size)
 *   - sel_write_access(struct file *file, char *buf, size_t size)
 *   - sel_write_create(struct file *file, char *buf, size_t size)
 *   - sel_write_relabel(struct file *file, char *buf, size_t size)
 *   - sel_write_user(struct file *file, char *buf, size_t size)
 *   - sel_write_member(struct file *file, char *buf, size_t size)
 *   - selinux_setprocattr(const char *name, void *value, size_t size)
 */
SF_STATIC int sel_filter_buf_pre_impl(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    sanitize_selinux_buf((char *)regs->regs[1], (size_t)regs->regs[2]);
    return 0;
}

/*
 * Handler 2: selinux_inode_setxattr
 *   Linux < 5.12 (android12-5.10 / android13-5.10):
 *     (struct dentry *dentry, const char *name, const void *value, size_t size, int flags)
 *     -> name=regs[1], value=regs[2], size=regs[3]
 *   Linux >= 5.12 (android13-5.15 .. android17-6.18):
 *     (struct mnt_idmap/user_namespace *, struct dentry *dentry, const char *name,
 *      const void *value, size_t size, int flags)
 *     -> name=regs[2], value=regs[3], size=regs[4]
 */
SF_STATIC int sel_filter_xattr_pre_impl(struct kprobe *p, struct pt_regs *regs)
{
    const char *name;
    char *value;
    size_t size;

    (void)p;
    if (!regs || !is_app_uid())
        return 0;

#ifdef __KERNEL_STD_BUILD__
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
    name  = (const char *)regs->regs[1];
    value = (char *)regs->regs[2];
    size  = (size_t)regs->regs[3];
#else
    name  = (const char *)regs->regs[2];
    value = (char *)regs->regs[3];
    size  = (size_t)regs->regs[4];
#endif
#else
    name  = (const char *)regs->regs[2];
    value = (char *)regs->regs[3];
    size  = (size_t)regs->regs[4];
#endif

    if (!streq_sec_selinux(name))
        return 0;

    sanitize_selinux_buf(value, size);
    return 0;
}

/*
 * Handler 3: selinux_setselfattr (Linux 6.8+, lsm_set_self_attr syscall)
 *   static int selinux_setselfattr(unsigned int attr, struct lsm_ctx *ctx, u32 size, u32 flags)
 *   struct lsm_ctx { u64 id; u64 flags; u64 len; u64 ctx_len; u8 ctx[]; }
 *     +0x18: ctx_len, +0x20: ctx[]
 */
SF_STATIC int sel_filter_selfattr_pre_impl(struct kprobe *p, struct pt_regs *regs)
{
    u8 *ctx;
    size_t total_size;
    u64 ctx_len;
    size_t max_len;

    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    ctx = (u8 *)regs->regs[1];
    total_size = (size_t)(u32)regs->regs[2];
    if (!ctx || total_size <= 0x20)
        return 0;

    ctx_len = *(const u64 *)(ctx + 0x18);
    max_len = total_size - 0x20;
    if (ctx_len < (u64)max_len)
        max_len = (size_t)ctx_len;

    sanitize_selinux_buf((char *)(ctx + 0x20), max_len);
    return 0;
}

struct sf_probe_slot {
    struct kprobe kp;
    int required;
    int registered;
};

#ifdef __KERNEL_STD_BUILD__
#define SF_HANDLER_BUF      sel_filter_buf_pre_impl
#define SF_HANDLER_XATTR    sel_filter_xattr_pre_impl
#define SF_HANDLER_SELFATTR sel_filter_selfattr_pre_impl
#else
extern int sel_filter_buf_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sel_filter_xattr_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sel_filter_selfattr_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int init_module(void);
extern void cleanup_module(void);
#define SF_HANDLER_BUF      sel_filter_buf_pre_tramp
#define SF_HANDLER_XATTR    sel_filter_xattr_pre_tramp
#define SF_HANDLER_SELFATTR sel_filter_selfattr_pre_tramp
#endif

static struct sf_probe_slot sf_probes[] = {
    { .kp = { .symbol_name = "sel_write_context",      .pre_handler = SF_HANDLER_BUF      }, .required = 1 },
    { .kp = { .symbol_name = "sel_write_access",       .pre_handler = SF_HANDLER_BUF      }, .required = 1 },
    { .kp = { .symbol_name = "sel_write_create",       .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_relabel",      .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_user",         .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_member",       .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "selinux_setprocattr",    .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "selinux_inode_setxattr", .pre_handler = SF_HANDLER_XATTR    }, .required = 0 },
    { .kp = { .symbol_name = "selinux_setselfattr",    .pre_handler = SF_HANDLER_SELFATTR }, .required = 0 },
};

#define SF_PROBE_COUNT (sizeof(sf_probes) / sizeof(sf_probes[0]))

static void sf_unregister_all(void)
{
    size_t i;

    for (i = SF_PROBE_COUNT; i > 0; i--) {
        if (sf_probes[i - 1].registered) {
            unregister_kprobe(&sf_probes[i - 1].kp);
            sf_probes[i - 1].registered = 0;
        }
    }
}

#ifdef __KERNEL_STD_BUILD__
static int __init selinux_filter_init(void)
{
    size_t i;
    int active = 0;

    for (i = 0; i < SF_PROBE_COUNT; i++) {
        int ret = register_kprobe(&sf_probes[i].kp);
        if (ret < 0) {
            if (sf_probes[i].required) {
                pr_err("selinux_filter: register_kprobe(%s) failed: %d\n",
                       sf_probes[i].kp.symbol_name, ret);
                sf_unregister_all();
                return ret;
            }
            pr_info("selinux_filter: optional probe %s skipped (%d)\n",
                    sf_probes[i].kp.symbol_name, ret);
        } else {
            sf_probes[i].registered = 1;
            active++;
        }
    }

    pr_info("selinux_filter: active (%d/%zu lock-free native-passthrough probes)\n",
            active, SF_PROBE_COUNT);
    return 0;
}

static void __exit selinux_filter_exit(void)
{
    sf_unregister_all();
    pr_info("selinux_filter: unloaded\n");
}

module_init(selinux_filter_init);
module_exit(selinux_filter_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("wqhlgr");
MODULE_DESCRIPTION("Lock-free native-passthrough SELinux context/access/procattr/xattr filter for KernelSU");
#else

__attribute__((section(".init.text"), used))
int selinux_filter_init_impl(void)
{
    size_t i;
    int active = 0;

    for (i = 0; i < SF_PROBE_COUNT; i++) {
        int ret = register_kprobe(&sf_probes[i].kp);
        if (ret < 0) {
            if (sf_probes[i].required) {
                _printk("\001" "3selinux_filter: register_kprobe(%s) failed: %d\n",
                        sf_probes[i].kp.symbol_name, ret);
                sf_unregister_all();
                return ret;
            }
            _printk("\001" "6selinux_filter: optional probe %s skipped (%d)\n",
                    sf_probes[i].kp.symbol_name, ret);
        } else {
            sf_probes[i].registered = 1;
            active++;
        }
    }

    _printk("\001" "6selinux_filter: active (%d/%lu lock-free native-passthrough probes)\n",
            active, (unsigned long)SF_PROBE_COUNT);
    return 0;
}

__attribute__((section(".exit.text"), used))
void selinux_filter_exit_impl(void)
{
    sf_unregister_all();
    _printk("\001" "6selinux_filter: unloaded\n");
}

/* Assembly wrappers with exact verified KCFI type hashes + BTI/PAC for GKI 6.18.21:
 *   kprobe_pre_handler_t KCFI = 0xc073bc77
 *   init_module          KCFI = 0x6fbb3035
 *   cleanup_module       KCFI = 0xe5c47d60
 */
__asm__(
    ".section .text,\"ax\",@progbits\n"
    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sel_filter_buf_pre_tramp\n"
    ".type sel_filter_buf_pre_tramp, @function\n"
    "sel_filter_buf_pre_tramp:\n"
    "    bti c\n"
    "    b sel_filter_buf_pre_impl\n"
    ".size sel_filter_buf_pre_tramp, .-sel_filter_buf_pre_tramp\n"

    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sel_filter_xattr_pre_tramp\n"
    ".type sel_filter_xattr_pre_tramp, @function\n"
    "sel_filter_xattr_pre_tramp:\n"
    "    bti c\n"
    "    b sel_filter_xattr_pre_impl\n"
    ".size sel_filter_xattr_pre_tramp, .-sel_filter_xattr_pre_tramp\n"

    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sel_filter_selfattr_pre_tramp\n"
    ".type sel_filter_selfattr_pre_tramp, @function\n"
    "sel_filter_selfattr_pre_tramp:\n"
    "    bti c\n"
    "    b sel_filter_selfattr_pre_impl\n"
    ".size sel_filter_selfattr_pre_tramp, .-sel_filter_selfattr_pre_tramp\n"

    ".section .init.text,\"ax\",@progbits\n"
    ".balign 4\n"
    ".word 0x6fbb3035\n"
    ".global init_module\n"
    ".type init_module, @function\n"
    "init_module:\n"
    "    bti c\n"
    "    b selinux_filter_init_impl\n"
    ".size init_module, .-init_module\n"

    ".section .exit.text,\"ax\",@progbits\n"
    ".balign 4\n"
    ".word 0xe5c47d60\n"
    ".global cleanup_module\n"
    ".type cleanup_module, @function\n"
    "cleanup_module:\n"
    "    bti c\n"
    "    b selinux_filter_exit_impl\n"
    ".size cleanup_module, .-cleanup_module\n"
);

/* Exact struct module (.gnu.linkonce.this_module, size 0x680 on GKI 6.18.21):
 *   +0x018: name ("selinux_filter")
 *   +0x178: init (&init_module)
 *   +0x600: exit (&cleanup_module)
 */
struct gki618_module {
    u8 _pad0[0x18];
    char name[56];
    u8 _pad1[0x178 - 0x50];
    int (*init)(void);
    u8 _pad2[0x600 - 0x180];
    void (*exit)(void);
    u8 _pad3[0x680 - 0x608];
} __attribute__((aligned(64)));

__attribute__((section(".gnu.linkonce.this_module"), used))
struct gki618_module __this_module = {
    .name = "selinux_filter",
    .init = init_module,
    .exit = cleanup_module,
};

extern void module_layout(void);

struct modversion_info {
    u64 crc;
    char name[56];
};

__attribute__((section("__versions"), used, aligned(8)))
static const struct modversion_info ____versions[] = {
    { 0x60801db3ULL, "module_layout" },
    { 0x100f01eaULL, "register_kprobe" },
    { 0x7ec06b6bULL, "unregister_kprobe" },
    { 0x16b5b21dULL, "_printk" },
};

__attribute__((section("__version_ext_crcs"), used, aligned(4)))
static const u32 ____version_ext_crcs[] = {
    0x60801db3U,
    0x100f01eaU,
    0x7ec06b6bU,
    0x16b5b21dU,
};

__attribute__((section("__version_ext_names"), used, aligned(1)))
static const char ____version_ext_names[] =
    "module_layout\0"
    "register_kprobe\0"
    "unregister_kprobe\0"
    "_printk\0";

__attribute__((section(".modinfo"), used, aligned(1)))
static const char ____modinfo[] =
    "license=GPL\0"
    "author=wqhlgr\0"
    "description=Lock-free native-passthrough SELinux context/access/procattr/xattr filter for KernelSU\0"
    "name=selinux_filter\0"
    "depends=\0"
    "vermagic=6.18.21-android17-5-o-maybe-dirty-4k SMP preempt mod_unload modversions aarch64\0";

__attribute__((section(".plt"), used, aligned(16)))
static const u8 _plt_placeholder = 0;
__attribute__((section(".init.plt"), used, aligned(1)))
static const u8 _init_plt_placeholder = 0;
__attribute__((section(".text.ftrace_trampoline"), used, aligned(1)))
static const u8 _ftrace_placeholder = 0;
__attribute__((section(".init.text.ftrace_trampoline"), used, aligned(1)))
static const u8 _init_ftrace_placeholder = 0;
#endif
