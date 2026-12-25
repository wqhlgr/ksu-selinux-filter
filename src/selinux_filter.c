/*
 * selinux_filter.c - Lock-free native-passthrough SELinux context/access/status filter
 * Author: wqhlgr
 *
 * Targets official KernelSU (LKM / GKI) and derivatives (e.g. FinaSU) on arm64.
 * All filtering applies strictly to Android app UIDs (uid % 100000 >= 10000);
 * root and system daemons (servicemanager, system_server, init, etc.) are 100%
 * untouched and kernel-global SELinux state is never modified.
 *
 * Probes registered (10 total):
 *   1-5. sel_write_{context,create,relabel,user,member} (kprobe):
 *        in-place equal-length substitution of root/module SELinux types.
 *   6.   sel_write_access (kretprobe):
 *        entry sanitizes custom types; return masks known stock-to-stock dirty
 *        sepolicy bits and normalizes app-visible avd.seqno to 1.
 *   7.   selinux_setprocattr (kprobe):
 *        sanitizes /proc/self/attr/{current,exec,fscreate,sockcreate,keycreate}.
 *   8.   selinux_inode_setxattr (kprobe):
 *        sanitizes "security.selinux" xattr writes (version-aware arg regs).
 *   9.   selinux_setselfattr (kprobe, Linux 6.8+):
 *        sanitizes lsm_set_self_attr syscall payloads.
 *  10.   sel_open_handle_status (kretprobe):
 *        runs stock sel_open_handle_status untouched (real status_lock & wchan),
 *        then swaps filp->private_data to a pre-allocated read-only status page
 *        (version=1, sequence=4, enforcing=1, policyload=1, deny_unknown=1)
 *        for app UIDs only; stock read/mmap ABI handlers remain 100% untouched.
 */

#ifdef __KERNEL_STD_BUILD__
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/gfp.h>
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
struct kretprobe_instance;
typedef int (*kprobe_pre_handler_t)(struct kprobe *, struct pt_regs *);
typedef int (*kretprobe_handler_t)(struct kretprobe_instance *, struct pt_regs *);

struct kprobe {
    u8 _pad0[0x30];
    const char *symbol_name;
    u8 _pad1[0x08];
    kprobe_pre_handler_t pre_handler;
    u8 _pad2[0x78 - 0x48];
};

struct kretprobe {
    struct kprobe kp;
    kretprobe_handler_t handler;
    kretprobe_handler_t entry_handler;
    int maxactive;
    int nmissed;
    size_t data_size;
    void *rph;
};

struct kretprobe_instance {
    u8 _node[0x30];
    char data[];
};

struct page;
struct file;

extern int register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);
extern int register_kretprobe(struct kretprobe *rp);
extern void unregister_kretprobe(struct kretprobe *rp);
extern struct page *__alloc_pages_noprof(u32 gfp, u32 order, int preferred_nid, void *nodemask);
extern int _printk(const char *fmt, ...);

static inline void *gki618_page_to_virt(const struct page *page)
{
    u64 addr = (0x00ffffd000000000ULL + ((u64)page << 6)) & 0x00fffffffffff000ULL;
    return (void *)(addr | 0xff00000000000000ULL);
}

static inline u32 get_current_uid_val(void)
{
    u64 task_ptr;
    const u8 *cred_ptr;
    u32 uid;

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

struct sf_selinux_status {
    u32 version;
    u32 sequence;
    u32 enforcing;
    u32 policyload;
    u32 deny_unknown;
};

static struct page *sf_status_page = 0;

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

    for (len = 0; len < size && buf[len] != '\0'; len++)
        ;
    if (len < 4)
        return 0;

    changed |= sanitize_token(buf, len, "unshare_lock_file", "zqxunsh_lock_file", 17);
    changed |= sanitize_token(buf, len, "yukizygisk_file",   "zqxyukizyg_file",   15);
    changed |= sanitize_token(buf, len, "lsposed_file",      "zqxlsp_filex",      12);
    changed |= sanitize_token(buf, len, "droidspacesd",      "zqxdroidspcd",      12);
    changed |= sanitize_token(buf, len, "magisk_file",       "zqxmgs_file",       11);
    changed |= sanitize_token(buf, len, "apatch_file",       "zqxapc_file",       11);
    changed |= sanitize_token(buf, len, "zygisk_file",       "zqxzyg_file",       11);
    changed |= sanitize_token(buf, len, "xposed_file",       "zqxxps_file",       11);
    changed |= sanitize_token(buf, len, "xposed_data",       "zqxxps_data",       11);
    changed |= sanitize_token(buf, len, "msd_daemon",        "zqx_daemon",        10);
    changed |= sanitize_token(buf, len, "ksu_file",          "zqx_file",           8);
    changed |= sanitize_token(buf, len, "su_file",           "zq_file",            7);
    changed |= sanitize_token(buf, len, "msd_app",           "zqx_app",            7);
    changed |= sanitize_token(buf, len, "adbroot",           "zqxroot",            7);
    changed |= sanitize_token(buf, len, "magisk",            "zqxmgs",             6);
    changed |= sanitize_token(buf, len, "apatch",            "zqxapc",             6);
    changed |= sanitize_token(buf, len, "ksu",               "zqx",                3);
    changed |= sanitize_token(buf, len, "su",                "zq",                 2);
    changed |= sanitize_token(buf, len, "kp",                "zq",                 2);
    return changed;
}

static int ctx_has_type(const char *s, size_t slen, const char *type, size_t tlen)
{
    size_t i, j;

    if (slen < tlen + 1)
        return 0;
    for (i = 0; i + tlen < slen; i++) {
        if (s[i] != ':')
            continue;
        for (j = 0; j < tlen; j++) {
            if (s[i + 1 + j] != type[j])
                break;
        }
        if (j != tlen)
            continue;
        if (i + 1 + tlen == slen || s[i + 1 + tlen] == ':')
            return 1;
    }
    return 0;
}

static u32 match_dirty_access_mask(const char *buf, size_t size)
{
    size_t len, p = 0;
    const char *t1, *t2, *t3;
    size_t l1, l2, l3;
    u32 tclass = 0;
    size_t i;

    if (!buf || size < 10)
        return 0;
    if (size > 4096)
        size = 4096;
    for (len = 0; len < size && buf[len] != '\0'; len++)
        ;

    while (p < len && (buf[p] == ' ' || buf[p] == '\t'))
        p++;
    t1 = buf + p;
    while (p < len && buf[p] != ' ' && buf[p] != '\t' && buf[p] != '\n' && buf[p] != '\r')
        p++;
    l1 = (size_t)((buf + p) - t1);

    while (p < len && (buf[p] == ' ' || buf[p] == '\t'))
        p++;
    t2 = buf + p;
    while (p < len && buf[p] != ' ' && buf[p] != '\t' && buf[p] != '\n' && buf[p] != '\r')
        p++;
    l2 = (size_t)((buf + p) - t2);

    while (p < len && (buf[p] == ' ' || buf[p] == '\t'))
        p++;
    t3 = buf + p;
    while (p < len && buf[p] >= '0' && buf[p] <= '9')
        p++;
    l3 = (size_t)((buf + p) - t3);

    if (l1 < 5 || l2 < 5 || l3 == 0 || l3 > 4)
        return 0;

    for (i = 0; i < l3; i++)
        tclass = tclass * 10U + (u32)(t3[i] - '0');

    if (tclass == 2U) {
        if (ctx_has_type(t1, l1, "system_server", 13) &&
            ctx_has_type(t2, l2, "system_server", 13))
            return 0x02000000U; /* process:execmem */
        if (ctx_has_type(t1, l1, "zygote", 6) &&
            ctx_has_type(t2, l2, "zygote", 6))
            return 0x02000000U; /* process:execmem */
    } else if (tclass == 6U) {
        if (ctx_has_type(t1, l1, "system_server", 13) &&
            ctx_has_type(t2, l2, "apk_data_file", 13))
            return 0x00004000U; /* file:execute */
        if (ctx_has_type(t1, l1, "zygote", 6) &&
            ctx_has_type(t2, l2, "system_lib_file", 15))
            return 0x00080000U; /* file:execmod */
    } else if (tclass == 8U) {
        if (ctx_has_type(t1, l1, "zygote", 6) &&
            ctx_has_type(t2, l2, "adb_data_file", 13))
            return 0x10000000U; /* dir:search */
    }
    return 0;
}

struct sf_access_ctx {
    char *buf;
    u32 clear_mask;
};

SF_STATIC int sel_access_entry_impl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    char *buf;
    size_t size;
    struct sf_access_ctx *ctx;

    if (!ri || !regs || !is_app_uid())
        return 1; /* skip ret_handler for root/system daemons */

    buf = (char *)regs->regs[1];
    size = (size_t)regs->regs[2];

    if (sanitize_selinux_buf(buf, size))
        return 1; /* native kernel will return -EINVAL */

    ctx = (struct sf_access_ctx *)ri->data;
    ctx->buf = buf;
    ctx->clear_mask = match_dirty_access_mask(buf, size);
    return 0;
}

/* Normalize 5th space-separated field (avd.seqno) in "%x %x %x %x %u %x" to "1" */
static size_t normalize_access_seqno(char *buf, size_t rv)
{
    size_t i, spaces = 0;
    size_t tok_start = 0, tok_end = 0;
    size_t old_len, diff, new_rv;

    for (i = 0; i < rv; i++) {
        if (buf[i] == ' ') {
            spaces++;
            if (spaces == 4) {
                tok_start = i + 1;
            } else if (spaces == 5) {
                tok_end = i;
                break;
            }
        }
    }
    if (spaces < 5 || tok_end <= tok_start)
        return rv;

    old_len = tok_end - tok_start;
    if (old_len == 1 && buf[tok_start] == '1')
        return rv;

    buf[tok_start] = '1';
    diff = old_len - 1;
    if (diff > 0) {
        for (i = tok_end; i < rv; i++)
            buf[i - diff] = buf[i];
        new_rv = rv - diff;
        buf[new_rv] = '\0';
        return new_rv;
    }
    return rv;
}

SF_STATIC int sel_access_ret_impl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_access_ctx *ctx;
    char *buf;
    long rv_signed;
    size_t rv;

    if (!ri || !regs)
        return 0;

    rv_signed = (long)regs->regs[0];
    if (rv_signed <= 0 || rv_signed >= 4096)
        return 0;
    rv = (size_t)rv_signed;

    ctx = (struct sf_access_ctx *)ri->data;
    buf = ctx->buf;
    if (!buf)
        return 0;

    /* 1. Mask dirty permission bit if this was one of the 5 stock-to-stock edges */
    if (ctx->clear_mask) {
        size_t hex_end = 0;
        u32 allowed = 0;
        while (hex_end < rv && buf[hex_end] != ' ') {
            char c = buf[hex_end];
            u32 d;
            if (c >= '0' && c <= '9')
                d = (u32)(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = (u32)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = (u32)(c - 'A' + 10);
            else
                break;
            allowed = (allowed << 4) | d;
            hex_end++;
            if (hex_end > 8)
                break;
        }
        if (hex_end > 0 && hex_end < rv && buf[hex_end] == ' ') {
            u32 new_allowed = allowed & ~ctx->clear_mask;
            if (new_allowed != allowed) {
                char hex_tmp[16];
                size_t new_len = 0, i;
                if (new_allowed == 0) {
                    hex_tmp[0] = '0';
                    new_len = 1;
                } else {
                    char rev[16];
                    size_t n = 0;
                    u32 v = new_allowed;
                    while (v > 0) {
                        u32 nib = v & 0xfU;
                        rev[n++] = (char)(nib < 10U ? ('0' + nib) : ('a' + (nib - 10U)));
                        v >>= 4;
                    }
                    for (i = 0; i < n; i++)
                        hex_tmp[i] = rev[n - 1 - i];
                    new_len = n;
                }
                if (new_len <= hex_end) {
                    size_t diff = hex_end - new_len;
                    for (i = 0; i < new_len; i++)
                        buf[i] = hex_tmp[i];
                    if (diff > 0) {
                        for (i = hex_end; i < rv; i++)
                            buf[i - diff] = buf[i];
                        rv -= diff;
                        buf[rv] = '\0';
                    }
                }
            }
        }
    }

    /* 2. Normalize avd.seqno to 1 for app UIDs to match sf_status_page.policyload */
    if (sf_status_page)
        rv = normalize_access_seqno(buf, rv);

    regs->regs[0] = (u64)rv;
    return 0;
}

/*
 * Status kretprobe: lets stock sel_open_handle_status run completely untouched
 * (preserving stock status_lock and wchan="sel_open_handle_status"), then swaps
 * filp->private_data to sf_status_page for app UIDs only.
 */
struct sf_status_open_ctx {
    struct file *filp;
};

SF_STATIC int sel_status_open_entry_impl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_status_open_ctx *ctx;

    if (!ri || !regs || !sf_status_page || !is_app_uid())
        return 1; /* skip ret_handler for root/system daemons */

    ctx = (struct sf_status_open_ctx *)ri->data;
    ctx->filp = (struct file *)regs->regs[1];
    return ctx->filp ? 0 : 1;
}

SF_STATIC int sel_status_open_ret_impl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_status_open_ctx *ctx;

    if (!ri || !regs || !sf_status_page)
        return 0;
    if ((long)regs->regs[0] != 0)
        return 0;

    ctx = (struct sf_status_open_ctx *)ri->data;
    if (!ctx->filp)
        return 0;

#ifdef __KERNEL_STD_BUILD__
    ctx->filp->private_data = sf_status_page;
#else
    /* Verified on GKI 6.18.21 arm64 from ref_ksu.ko (my_sel_open_handle_status):
     *   offsetof(struct file, private_data) == 0x18
     */
    *(struct page **)((u8 *)ctx->filp + 0x18) = sf_status_page;
#endif
    return 0;
}

SF_STATIC int sel_filter_buf_pre_impl(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    sanitize_selinux_buf((char *)regs->regs[1], (size_t)regs->regs[2]);
    return 0;
}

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
#define SF_HANDLER_BUF       sel_filter_buf_pre_impl
#define SF_HANDLER_XATTR     sel_filter_xattr_pre_impl
#define SF_HANDLER_SELFATTR  sel_filter_selfattr_pre_impl
#define SF_ACC_ENTRY         sel_access_entry_impl
#define SF_ACC_RET           sel_access_ret_impl
#define SF_STAT_ENTRY        sel_status_open_entry_impl
#define SF_STAT_RET          sel_status_open_ret_impl
#else
extern int sel_filter_buf_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sel_filter_xattr_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sel_filter_selfattr_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sel_access_entry_tramp(struct kretprobe_instance *ri, struct pt_regs *regs);
extern int sel_access_ret_tramp(struct kretprobe_instance *ri, struct pt_regs *regs);
extern int sel_status_open_entry_tramp(struct kretprobe_instance *ri, struct pt_regs *regs);
extern int sel_status_open_ret_tramp(struct kretprobe_instance *ri, struct pt_regs *regs);
extern int init_module(void);
extern void cleanup_module(void);
#define SF_HANDLER_BUF       sel_filter_buf_pre_tramp
#define SF_HANDLER_XATTR     sel_filter_xattr_pre_tramp
#define SF_HANDLER_SELFATTR  sel_filter_selfattr_pre_tramp
#define SF_ACC_ENTRY         sel_access_entry_tramp
#define SF_ACC_RET           sel_access_ret_tramp
#define SF_STAT_ENTRY        sel_status_open_entry_tramp
#define SF_STAT_RET          sel_status_open_ret_tramp
#endif

static struct sf_probe_slot sf_probes[] = {
    { .kp = { .symbol_name = "sel_write_context",      .pre_handler = SF_HANDLER_BUF      }, .required = 1 },
    { .kp = { .symbol_name = "sel_write_create",       .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_relabel",      .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_user",         .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_member",       .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "selinux_setprocattr",    .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "selinux_inode_setxattr", .pre_handler = SF_HANDLER_XATTR    }, .required = 0 },
    { .kp = { .symbol_name = "selinux_setselfattr",    .pre_handler = SF_HANDLER_SELFATTR }, .required = 0 },
};

static struct kretprobe sf_access_rp = {
    .kp = { .symbol_name = "sel_write_access" },
    .entry_handler = SF_ACC_ENTRY,
    .handler       = SF_ACC_RET,
    .data_size     = sizeof(struct sf_access_ctx),
    .maxactive     = 64,
};

static struct kretprobe sf_status_rp = {
    .kp = { .symbol_name = "sel_open_handle_status" },
    .entry_handler = SF_STAT_ENTRY,
    .handler       = SF_STAT_RET,
    .data_size     = sizeof(struct sf_status_open_ctx),
    .maxactive     = 32,
};

static int sf_access_rp_ok = 0;
static int sf_status_rp_ok = 0;

#define SF_PROBE_COUNT (sizeof(sf_probes) / sizeof(sf_probes[0]))

static void sf_init_status_page(void)
{
    struct sf_selinux_status *st;

#ifdef __KERNEL_STD_BUILD__
    sf_status_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!sf_status_page)
        return;
    st = (struct sf_selinux_status *)page_address(sf_status_page);
#else
    /* GFP_KERNEL | __GFP_ZERO = 0xdc0 on Android 17 GKI 6.18.21 (verified from ref_ksu.ko) */
    sf_status_page = __alloc_pages_noprof(0xdc0U, 0U, 0, (void *)0);
    if (!sf_status_page)
        return;
    st = (struct sf_selinux_status *)gki618_page_to_virt(sf_status_page);
#endif
    st->version      = 1U;
    st->sequence     = 4U;
    st->enforcing    = 1U;
    st->policyload   = 1U;
    st->deny_unknown = 1U;
}

static void sf_unregister_all(void)
{
    size_t i;

    if (sf_status_rp_ok) {
        unregister_kretprobe(&sf_status_rp);
        sf_status_rp_ok = 0;
    }
    if (sf_access_rp_ok) {
        unregister_kretprobe(&sf_access_rp);
        sf_access_rp_ok = 0;
    }
    for (i = SF_PROBE_COUNT; i > 0; i--) {
        if (sf_probes[i - 1].registered) {
            unregister_kprobe(&sf_probes[i - 1].kp);
            sf_probes[i - 1].registered = 0;
        }
    }
    /* Intentionally keep the single 4KB sf_status_page pinned across rmmod
     * so any app holding an open/mmap'd /sys/fs/selinux/status never UAFs. */
}

#ifdef __KERNEL_STD_BUILD__
static int __init selinux_filter_init(void)
{
    size_t i;
    int ret;
    int active = 0;

    sf_init_status_page();

    for (i = 0; i < SF_PROBE_COUNT; i++) {
        ret = register_kprobe(&sf_probes[i].kp);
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

    ret = register_kretprobe(&sf_access_rp);
    if (ret < 0) {
        pr_err("selinux_filter: register_kretprobe(sel_write_access) failed: %d\n", ret);
        sf_unregister_all();
        return ret;
    }
    sf_access_rp_ok = 1;
    active++;

    if (sf_status_page) {
        ret = register_kretprobe(&sf_status_rp);
        if (ret == 0) {
            sf_status_rp_ok = 1;
            active++;
        } else {
            sf_status_page = NULL;
            pr_info("selinux_filter: optional probe sel_open_handle_status skipped (%d)\n", ret);
        }
    }

    pr_info("selinux_filter: active (%d/%zu probes, lock-free native passthrough)\n",
            active, SF_PROBE_COUNT + 2);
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
MODULE_DESCRIPTION("Lock-free native-passthrough SELinux context/access/procattr/xattr/status filter for KernelSU");
#else

__attribute__((section(".init.text"), used))
int selinux_filter_init_impl(void)
{
    size_t i;
    int ret;
    int active = 0;

    sf_init_status_page();

    for (i = 0; i < SF_PROBE_COUNT; i++) {
        ret = register_kprobe(&sf_probes[i].kp);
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

    ret = register_kretprobe(&sf_access_rp);
    if (ret < 0) {
        _printk("\001" "3selinux_filter: register_kretprobe(sel_write_access) failed: %d\n", ret);
        sf_unregister_all();
        return ret;
    }
    sf_access_rp_ok = 1;
    active++;

    if (sf_status_page) {
        ret = register_kretprobe(&sf_status_rp);
        if (ret == 0) {
            sf_status_rp_ok = 1;
            active++;
        } else {
            sf_status_page = 0;
            _printk("\001" "6selinux_filter: optional probe sel_open_handle_status skipped (%d)\n", ret);
        }
    }

    _printk("\001" "6selinux_filter: active (%d/%lu probes, lock-free native passthrough)\n",
            active, (unsigned long)(SF_PROBE_COUNT + 2));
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
 *   kretprobe_handler_t  KCFI = 0xf4cf8cc7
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

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global sel_access_entry_tramp\n"
    ".type sel_access_entry_tramp, @function\n"
    "sel_access_entry_tramp:\n"
    "    bti c\n"
    "    b sel_access_entry_impl\n"
    ".size sel_access_entry_tramp, .-sel_access_entry_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global sel_access_ret_tramp\n"
    ".type sel_access_ret_tramp, @function\n"
    "sel_access_ret_tramp:\n"
    "    bti c\n"
    "    b sel_access_ret_impl\n"
    ".size sel_access_ret_tramp, .-sel_access_ret_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global sel_status_open_entry_tramp\n"
    ".type sel_status_open_entry_tramp, @function\n"
    "sel_status_open_entry_tramp:\n"
    "    bti c\n"
    "    b sel_status_open_entry_impl\n"
    ".size sel_status_open_entry_tramp, .-sel_status_open_entry_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global sel_status_open_ret_tramp\n"
    ".type sel_status_open_ret_tramp, @function\n"
    "sel_status_open_ret_tramp:\n"
    "    bti c\n"
    "    b sel_status_open_ret_impl\n"
    ".size sel_status_open_ret_tramp, .-sel_status_open_ret_tramp\n"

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

struct modversion_info {
    u64 crc;
    char name[56];
};

__attribute__((section("__versions"), used, aligned(8)))
static const struct modversion_info ____versions[] = {};

__attribute__((section(".modinfo"), used, aligned(1)))
static const char ____modinfo[] =
    "license=GPL\0"
    "author=wqhlgr\0"
    "description=Lock-free native-passthrough SELinux context/access/procattr/xattr/status filter for KernelSU\0"
    "name=selinux_filter\0"
    "depends=\0"
    "vermagic=6.18.21-android17-5-o-maybe-dirty-4k SMP preempt mod_unload modversions aarch64\0";

__attribute__((section(".plt"), used, aligned(16)))
static const u8 _plt_placeholder = 0;
__attribute__((section(".init.plt"), used, aligned(16)))
static const u8 _init_plt_placeholder = 0;
__attribute__((section(".text.ftrace_trampoline"), used, aligned(16)))
static const u8 _ftrace_placeholder = 0;
__attribute__((section(".init.text.ftrace_trampoline"), used, aligned(16)))
static const u8 _init_ftrace_placeholder = 0;
#endif
