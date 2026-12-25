/*
 * sepolicy_diff.c - Zero-dependency freestanding arm64 SELinux policy diff tool
 * Author: wqhlgr
 *
 * Compares the device's stock read-only SELinux binary policy
 * (/{odm,vendor,system}/etc/selinux/precompiled_sepolicy) against the live
 * kernel policy (/sys/fs/selinux/policy) and emits dynamic filter rules for
 * selinux_filter.ko:
 *   CLEAR
 *   T:<added_type_name>
 *   E:<stock_stype>,<stock_ttype>,<tclass_id>,<added_perm_mask_hex>
 *   COMMIT
 *
 * Also supports fallback scanning of /data/adb/modules/<mod>/sepolicy.rule
 * when no stock precompiled_sepolicy file exists on the device.
 *
 * Usage:
 *   sepolicy-diff                       # auto-detect stock & live, print to stdout
 *   sepolicy-diff --apply <param_path>  # apply rules in <=3500B chunks to sysfs param
 *   sepolicy-diff <stock_pol> <live_pol>
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long      u64;
typedef long               i64;
typedef unsigned long      size_t;

/* ARM64 Linux syscall numbers */
#define SYS_openat      56
#define SYS_close       57
#define SYS_getdents64  61
#define SYS_read        63
#define SYS_write       64
#define SYS_fstat       80
#define SYS_exit_group  94
#define SYS_munmap      215
#define SYS_mmap        222

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_DIRECTORY     0x10000
#define PROT_READ       1
#define PROT_WRITE      2
#define MAP_PRIVATE     2
#define MAP_ANONYMOUS   0x20

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    register u64 x8 __asm__("x8") = nr;
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    register u64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
        : "memory", "cc");
    return (i64)x0;
}

static size_t slen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int streq(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static int streq_n(const char *a, size_t alen, const char *b, size_t blen)
{
    size_t i;
    if (alen != blen) return 0;
    for (i = 0; i < alen; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static void mem_copy(void *dst, const void *src, size_t n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    size_t i;
    for (i = 0; i < n; i++) d[i] = s[i];
}

static void mem_zero(void *dst, size_t n)
{
    u8 *d = (u8 *)dst;
    size_t i;
    for (i = 0; i < n; i++) d[i] = 0;
}

static void write_fd_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        i64 r = sc6(SYS_write, (u64)fd, (u64)(buf + off), len - off, 0, 0, 0);
        if (r <= 0) break;
        off += (size_t)r;
    }
}

static void err_str(const char *s)
{
    write_fd_all(2, s, slen(s));
}

/* Simple bump allocator backed by anonymous mmap (64 MB max) */
static u8 *arena_base = 0;
static size_t arena_off = 0;
static size_t arena_cap = 0;

static void *xalloc(size_t sz)
{
    sz = (sz + 7UL) & ~7UL;
    if (!arena_base) {
        arena_cap = 64UL * 1024UL * 1024UL;
        i64 p = sc6(SYS_mmap, 0, arena_cap, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1, 0);
        if (p < 0 && p > -4096)
            sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
        arena_base = (u8 *)p;
    }
    if (arena_off + sz > arena_cap)
        sc6(SYS_exit_group, 3, 0, 0, 0, 0, 0);
    void *ptr = arena_base + arena_off;
    arena_off += sz;
    return ptr;
}

/* Read entire file into bump-allocated buffer (works on /sys/fs/selinux/policy where fstat size may be 0 or exact) */
static int read_entire_file(const char *path, u8 **out_buf, size_t *out_len)
{
    i64 fd = sc6(SYS_openat, (u64)AT_FDCWD, (u64)path, O_RDONLY, 0, 0, 0);
    if (fd < 0)
        return -1;

    /* Allocate up to 16 MB in an anonymous mmap region and read until EOF */
    size_t cap = 16UL * 1024UL * 1024UL;
    i64 p = sc6(SYS_mmap, 0, cap, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1, 0);
    if (p < 0 && p > -4096) {
        sc6(SYS_close, (u64)fd, 0, 0, 0, 0, 0);
        return -1;
    }

    u8 *buf = (u8 *)p;
    size_t total = 0;
    while (total < cap) {
        i64 n = sc6(SYS_read, (u64)fd, (u64)(buf + total), cap - total, 0, 0, 0);
        if (n < 0) {
            sc6(SYS_close, (u64)fd, 0, 0, 0, 0, 0);
            sc6(SYS_munmap, (u64)buf, cap, 0, 0, 0, 0);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    sc6(SYS_close, (u64)fd, 0, 0, 0, 0, 0);
    *out_buf = buf;
    *out_len = total;
    return 0;
}

/* Binary policydb reader */
struct reader {
    const u8 *d;
    size_t len;
    size_t p;
    int err;
};

static u32 r_u32(struct reader *r)
{
    if (r->err || r->p + 4 > r->len) { r->err = 1; return 0; }
    const u8 *b = r->d + r->p;
    r->p += 4;
    return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

static u16 r_u16(struct reader *r)
{
    if (r->err || r->p + 2 > r->len) { r->err = 1; return 0; }
    const u8 *b = r->d + r->p;
    r->p += 2;
    return (u16)b[0] | ((u16)b[1] << 8);
}

static const char *r_bytes(struct reader *r, size_t n)
{
    if (r->err || r->p + n > r->len) { r->err = 1; return ""; }
    const char *ptr = (const char *)(r->d + r->p);
    r->p += n;
    return ptr;
}

static void r_skip_ebitmap(struct reader *r)
{
    (void)r_u32(r); /* mapsize */
    (void)r_u32(r); /* highbit */
    u32 count = r_u32(r);
    if (r->err || (u64)count * 12ULL > r->len - r->p) { r->err = 1; return; }
    r->p += (size_t)count * 12UL;
}

static void r_skip_mls_level(struct reader *r)
{
    (void)r_u32(r);
    r_skip_ebitmap(r);
}

static void r_skip_mls_range(struct reader *r)
{
    u32 items = r_u32(r);
    (void)r_u32(r);
    if (items > 1) (void)r_u32(r);
    r_skip_ebitmap(r);
    if (items > 1) r_skip_ebitmap(r);
}

static void r_skip_constraints(struct reader *r, u32 ncons, u32 ver)
{
    u32 i, j;
    for (i = 0; i < ncons && !r->err; i++) {
        (void)r_u32(r); /* perms */
        u32 nexpr = r_u32(r);
        for (j = 0; j < nexpr && !r->err; j++) {
            u32 et = r_u32(r);
            (void)r_u32(r); /* attr */
            (void)r_u32(r); /* op */
            if (et == 5) { /* CEXPR_NAMES */
                r_skip_ebitmap(r);
                if (ver >= 25) {
                    r_skip_ebitmap(r);
                    r_skip_ebitmap(r);
                    (void)r_u32(r);
                }
            }
        }
    }
}

/* Open-addressed string->id hash table (max 32768 slots) */
#define STR_HT_SIZE 32768U
struct str_slot {
    const char *key;
    u32 klen;
    u32 val;
    u8 used;
};

static u32 hash_str(const char *s, size_t n)
{
    u32 h = 2166136261U;
    size_t i;
    for (i = 0; i < n; i++) {
        h ^= (u8)s[i];
        h *= 16777619U;
    }
    return h;
}

static void str_ht_put(struct str_slot *ht, const char *k, u32 klen, u32 val)
{
    u32 idx = hash_str(k, klen) & (STR_HT_SIZE - 1U);
    while (ht[idx].used) {
        if (streq_n(ht[idx].key, ht[idx].klen, k, klen)) {
            ht[idx].val = val;
            return;
        }
        idx = (idx + 1U) & (STR_HT_SIZE - 1U);
    }
    ht[idx].used = 1;
    ht[idx].key = k;
    ht[idx].klen = klen;
    ht[idx].val = val;
}

static int str_ht_get(const struct str_slot *ht, const char *k, u32 klen, u32 *out)
{
    u32 idx = hash_str(k, klen) & (STR_HT_SIZE - 1U);
    while (ht[idx].used) {
        if (streq_n(ht[idx].key, ht[idx].klen, k, klen)) {
            if (out) *out = ht[idx].val;
            return 1;
        }
        idx = (idx + 1U) & (STR_HT_SIZE - 1U);
    }
    return 0;
}

/* AVTAB allow hash table keyed by (s_id<<32 | t_id<<16 | c_id) in canonical stock IDs */
#define AV_HT_SIZE 524288U
struct av_slot {
    u64 key;
    u32 mask;
    u8 used;
};

static u32 hash_u64(u64 x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return (u32)x;
}

static void av_ht_or(struct av_slot *ht, u64 key, u32 mask)
{
    u32 idx = hash_u64(key) & (AV_HT_SIZE - 1U);
    while (ht[idx].used) {
        if (ht[idx].key == key) {
            ht[idx].mask |= mask;
            return;
        }
        idx = (idx + 1U) & (AV_HT_SIZE - 1U);
    }
    ht[idx].used = 1;
    ht[idx].key = key;
    ht[idx].mask = mask;
}

static u32 av_ht_get(const struct av_slot *ht, u64 key)
{
    u32 idx = hash_u64(key) & (AV_HT_SIZE - 1U);
    while (ht[idx].used) {
        if (ht[idx].key == key)
            return ht[idx].mask;
        idx = (idx + 1U) & (AV_HT_SIZE - 1U);
    }
    return 0;
}

struct sym_entry {
    const char *name;
    u32 len;
    u32 props;
};

struct parsed_policy {
    u32 ver;
    u32 max_type;
    u32 max_class;
    struct sym_entry *types;   /* indexed by 1..max_type */
    struct sym_entry *classes; /* indexed by 1..max_class */
    struct str_slot *type_by_name;
    struct str_slot *class_by_name;
    const u8 *av_start;
    size_t av_rem;
    u32 av_nel;
};

static int parse_policy_header_and_syms(const u8 *buf, size_t len, struct parsed_policy *pol)
{
    struct reader r = { buf, len, 0, 0 };
    u32 i;

    if (r_u32(&r) != 0xf97cff8cU)
        return -1;
    u32 slen_sig = r_u32(&r);
    (void)r_bytes(&r, slen_sig);
    pol->ver = r_u32(&r);
    (void)r_u32(&r); /* config */
    (void)r_u32(&r); /* sym_num */
    (void)r_u32(&r); /* ocon_num */
    if (pol->ver >= 22) r_skip_ebitmap(&r);
    if (pol->ver >= 23) r_skip_ebitmap(&r);

    /* 0: commons */
    (void)r_u32(&r);
    u32 c_nel = r_u32(&r);
    for (i = 0; i < c_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        (void)r_u32(&r);
        (void)r_u32(&r);
        u32 p_nel = r_u32(&r);
        (void)r_bytes(&r, klen);
        u32 j;
        for (j = 0; j < p_nel && !r.err; j++) {
            u32 pklen = r_u32(&r);
            (void)r_u32(&r);
            (void)r_bytes(&r, pklen);
        }
    }

    /* 1: classes */
    u32 cl_nprim = r_u32(&r);
    u32 cl_nel = r_u32(&r);
    if (r.err || cl_nprim > 2048U) return -1;
    pol->max_class = cl_nprim;
    pol->classes = (struct sym_entry *)xalloc((cl_nprim + 2U) * sizeof(struct sym_entry));
    mem_zero(pol->classes, (cl_nprim + 2U) * sizeof(struct sym_entry));
    pol->class_by_name = (struct str_slot *)xalloc(STR_HT_SIZE * sizeof(struct str_slot));
    mem_zero(pol->class_by_name, STR_HT_SIZE * sizeof(struct str_slot));

    for (i = 0; i < cl_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        u32 clen = r_u32(&r);
        u32 val = r_u32(&r);
        (void)r_u32(&r);
        u32 p_nel = r_u32(&r);
        u32 ncons = r_u32(&r);
        const char *name = r_bytes(&r, klen);
        if (clen) (void)r_bytes(&r, clen);
        if (val <= cl_nprim) {
            pol->classes[val].name = name;
            pol->classes[val].len = klen;
            str_ht_put(pol->class_by_name, name, klen, val);
        }
        u32 j;
        for (j = 0; j < p_nel && !r.err; j++) {
            u32 pklen = r_u32(&r);
            (void)r_u32(&r);
            (void)r_bytes(&r, pklen);
        }
        r_skip_constraints(&r, ncons, pol->ver);
        if (pol->ver >= 19) {
            u32 nvt = r_u32(&r);
            r_skip_constraints(&r, nvt, pol->ver);
        }
        if (pol->ver >= 27) {
            (void)r_u32(&r); (void)r_u32(&r); (void)r_u32(&r);
        }
        if (pol->ver >= 28)
            (void)r_u32(&r);
    }

    /* 2: roles */
    (void)r_u32(&r);
    u32 ro_nel = r_u32(&r);
    for (i = 0; i < ro_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        (void)r_u32(&r);
        if (pol->ver >= 24) (void)r_u32(&r);
        (void)r_bytes(&r, klen);
        r_skip_ebitmap(&r);
        r_skip_ebitmap(&r);
    }

    /* 3: types */
    u32 ty_nprim = r_u32(&r);
    u32 ty_nel = r_u32(&r);
    if (r.err || ty_nprim > 32768U) return -1;
    pol->max_type = ty_nprim;
    pol->types = (struct sym_entry *)xalloc((ty_nprim + 2U) * sizeof(struct sym_entry));
    mem_zero(pol->types, (ty_nprim + 2U) * sizeof(struct sym_entry));
    pol->type_by_name = (struct str_slot *)xalloc(STR_HT_SIZE * sizeof(struct str_slot));
    mem_zero(pol->type_by_name, STR_HT_SIZE * sizeof(struct str_slot));

    for (i = 0; i < ty_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        u32 val = r_u32(&r);
        u32 props = r_u32(&r);
        if (pol->ver >= 24) (void)r_u32(&r); /* bounds */
        const char *name = r_bytes(&r, klen);
        if (val <= ty_nprim) {
            pol->types[val].name = name;
            pol->types[val].len = klen;
            pol->types[val].props = props;
            str_ht_put(pol->type_by_name, name, klen, val);
        }
    }

    /* 4: users */
    (void)r_u32(&r);
    u32 us_nel = r_u32(&r);
    for (i = 0; i < us_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        (void)r_u32(&r);
        if (pol->ver >= 24) (void)r_u32(&r);
        (void)r_bytes(&r, klen);
        r_skip_ebitmap(&r);
        r_skip_mls_range(&r);
        r_skip_mls_level(&r);
    }

    /* 5: bools */
    (void)r_u32(&r);
    u32 bo_nel = r_u32(&r);
    for (i = 0; i < bo_nel && !r.err; i++) {
        (void)r_u32(&r); (void)r_u32(&r);
        u32 klen = r_u32(&r);
        (void)r_bytes(&r, klen);
    }

    /* 6: levels */
    (void)r_u32(&r);
    u32 lv_nel = r_u32(&r);
    for (i = 0; i < lv_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        (void)r_u32(&r);
        (void)r_bytes(&r, klen);
        r_skip_mls_level(&r);
    }

    /* 7: cats */
    (void)r_u32(&r);
    u32 ca_nel = r_u32(&r);
    for (i = 0; i < ca_nel && !r.err; i++) {
        u32 klen = r_u32(&r);
        (void)r_u32(&r);
        (void)r_u32(&r);
        (void)r_bytes(&r, klen);
    }

    pol->av_nel = r_u32(&r);
    if (r.err) return -1;
    pol->av_start = r.d + r.p;
    pol->av_rem = r.len - r.p;
    return 0;
}

/* Output builder */
static char out_buf[65536];
static size_t out_len = 0;

static void out_bytes(const char *s, size_t n)
{
    if (out_len + n >= sizeof(out_buf) - 1) return;
    mem_copy(out_buf + out_len, s, n);
    out_len += n;
}

static void out_str(const char *s)
{
    out_bytes(s, slen(s));
}

static void out_u32_dec(u32 v)
{
    char tmp[16];
    size_t n = 0;
    if (v == 0) { out_bytes("0", 1); return; }
    while (v > 0) { tmp[n++] = (char)('0' + (v % 10U)); v /= 10U; }
    while (n > 0) { out_bytes(&tmp[--n], 1); }
}

static void out_u32_hex(u32 v)
{
    char tmp[16];
    size_t n = 0;
    if (v == 0) { out_bytes("0", 1); return; }
    while (v > 0) {
        u32 d = v & 0xfU;
        tmp[n++] = (char)(d < 10U ? ('0' + d) : ('a' + (d - 10U)));
        v >>= 4;
    }
    while (n > 0) { out_bytes(&tmp[--n], 1); }
}

/* Emit lines to sysfs param file in safe chunks <= 3500 bytes */
static int apply_to_sysfs(const char *param_path)
{
    size_t pos = 0;
    while (pos < out_len) {
        size_t end = pos;
        while (end < out_len) {
            size_t nl = end;
            while (nl < out_len && out_buf[nl] != '\n') nl++;
            if (nl < out_len) nl++;
            if (nl - pos > 3500 && end > pos)
                break;
            end = nl;
            if (end - pos >= 3500)
                break;
        }
        i64 fd = sc6(SYS_openat, (u64)AT_FDCWD, (u64)param_path, O_WRONLY, 0, 0, 0);
        if (fd < 0)
            return -1;
        i64 r = sc6(SYS_write, (u64)fd, (u64)(out_buf + pos), end - pos, 0, 0, 0);
        sc6(SYS_close, (u64)fd, 0, 0, 0, 0, 0);
        if (r < 0)
            return -1;
        pos = end;
    }
    return 0;
}

static int file_exists(const char *path)
{
    i64 fd = sc6(SYS_openat, (u64)AT_FDCWD, (u64)path, O_RDONLY, 0, 0, 0);
    if (fd >= 0) {
        sc6(SYS_close, (u64)fd, 0, 0, 0, 0, 0);
        return 1;
    }
    return 0;
}

static const char *find_stock_policy(void)
{
    static const char *const candidates[] = {
        "/odm/etc/selinux/precompiled_sepolicy",
        "/vendor/etc/selinux/precompiled_sepolicy",
        "/system/etc/selinux/precompiled_sepolicy",
        "/system_ext/etc/selinux/precompiled_sepolicy",
        "/product/etc/selinux/precompiled_sepolicy",
        0
    };
    int i;
    for (i = 0; candidates[i]; i++) {
        if (file_exists(candidates[i]))
            return candidates[i];
    }
    return 0;
}

/* Parse stock & live policies and emit CLEAR / T:... / E:... / COMMIT */
static int run_binary_diff(const char *stock_path, const char *live_path)
{
    u8 *sbuf = 0, *lbuf = 0;
    size_t slen_b = 0, llen_b = 0;
    struct parsed_policy spol, lpol;
    u32 i;

    if (read_entire_file(stock_path, &sbuf, &slen_b) != 0)
        return -1;
    if (read_entire_file(live_path, &lbuf, &llen_b) != 0)
        return -1;

    mem_zero(&spol, sizeof(spol));
    mem_zero(&lpol, sizeof(lpol));
    if (parse_policy_header_and_syms(sbuf, slen_b, &spol) != 0)
        return -1;
    if (parse_policy_header_and_syms(lbuf, llen_b, &lpol) != 0)
        return -1;

    /* Exact binary diff mode: clear baseline so stock-present types (e.g. OEM stock `su`)
     * are not falsely turned into -EINVAL; only truly added types (T_live - T_stock) and
     * added stock->stock allow bits (AVTAB_live - AVTAB_stock) are filtered. */
    out_str("CLEAR_ALL\n");

    /* 1. Map live type ID -> stock type ID (0 means ADDED custom type!) */
    u32 *l2s_type = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
    mem_zero(l2s_type, (lpol.max_type + 2U) * sizeof(u32));

    u32 added_count = 0;
    for (i = 1; i <= lpol.max_type; i++) {
        if (!lpol.types[i].name || lpol.types[i].len == 0)
            continue;
        u32 sid = 0;
        if (str_ht_get(spol.type_by_name, lpol.types[i].name, lpol.types[i].len, &sid)) {
            l2s_type[i] = sid;
        } else {
            l2s_type[i] = 0;
            /* Emit every added concrete type (not attribute) */
            if (!(lpol.types[i].props & 2U) && lpol.types[i].len >= 2 && lpol.types[i].len <= 63) {
                if (added_count < 120) {
                    out_str("T:");
                    out_bytes(lpol.types[i].name, lpol.types[i].len);
                    out_str("\n");
                    added_count++;
                }
            }
        }
    }

    /* Map live class ID -> stock class ID */
    u32 *l2s_class = (u32 *)xalloc((lpol.max_class + 2U) * sizeof(u32));
    mem_zero(l2s_class, (lpol.max_class + 2U) * sizeof(u32));
    for (i = 1; i <= lpol.max_class; i++) {
        if (!lpol.classes[i].name || lpol.classes[i].len == 0)
            continue;
        u32 scid = 0;
        if (str_ht_get(spol.class_by_name, lpol.classes[i].name, lpol.classes[i].len, &scid))
            l2s_class[i] = scid;
    }

    /* 2. Build stock AVTAB_ALLOWED map keyed by stock (st, tt, tc) */
    struct av_slot *stock_av = (struct av_slot *)xalloc(AV_HT_SIZE * sizeof(struct av_slot));
    mem_zero(stock_av, AV_HT_SIZE * sizeof(struct av_slot));
    {
        struct reader r = { spol.av_start, spol.av_rem, 0, 0 };
        for (i = 0; i < spol.av_nel && !r.err; i++) {
            u16 st = r_u16(&r);
            u16 tt = r_u16(&r);
            u16 tc = r_u16(&r);
            u16 spec = r_u16(&r);
            if (spec & 0x0700U) {
                (void)r_bytes(&r, 34);
            } else {
                u32 datum = r_u32(&r);
                if (spec == 0x0001U) {
                    u64 key = ((u64)st << 32) | ((u64)tt << 16) | (u64)tc;
                    av_ht_or(stock_av, key, datum);
                }
            }
        }
    }

    /* 3. Build live AVTAB_ALLOWED map for stock->stock concrete rules and diff */
    struct av_slot *live_av = (struct av_slot *)xalloc(AV_HT_SIZE * sizeof(struct av_slot));
    mem_zero(live_av, AV_HT_SIZE * sizeof(struct av_slot));
    u64 *seen_keys = (u64 *)xalloc(65536UL * sizeof(u64));
    u32 seen_cnt = 0;
    {
        struct reader r = { lpol.av_start, lpol.av_rem, 0, 0 };
        for (i = 0; i < lpol.av_nel && !r.err; i++) {
            u16 st = r_u16(&r);
            u16 tt = r_u16(&r);
            u16 tc = r_u16(&r);
            u16 spec = r_u16(&r);
            if (spec & 0x0700U) {
                (void)r_bytes(&r, 34);
            } else {
                u32 datum = r_u32(&r);
                if (spec != 0x0001U) continue;
                if (st > lpol.max_type || tt > lpol.max_type || tc > lpol.max_class) continue;
                /* Skip rules involving added custom types (already blocked by T:) */
                u32 sst = l2s_type[st];
                u32 stt = l2s_type[tt];
                u32 stc = l2s_class[tc];
                if (!sst || !stt || !stc) continue;
                /* Skip attribute-keyed rules */
                if ((lpol.types[st].props & 2U) || (lpol.types[tt].props & 2U)) continue;
                u64 skey = ((u64)sst << 32) | ((u64)stt << 16) | (u64)stc;
                u32 smask = av_ht_get(stock_av, skey);
                u32 diff_bits = datum & ~smask;
                if (diff_bits) {
                    u64 lkey = ((u64)st << 32) | ((u64)tt << 16) | (u64)tc;
                    if (av_ht_get(live_av, lkey) == 0 && seen_cnt < 65536U)
                        seen_keys[seen_cnt++] = lkey;
                    av_ht_or(live_av, lkey, diff_bits);
                }
            }
        }
    }

    u32 edge_count = 0;
    for (i = 0; i < seen_cnt && edge_count < 120U; i++) {
        u64 lkey = seen_keys[i];
        u32 st = (u32)(lkey >> 32);
        u32 tt = (u32)((lkey >> 16) & 0xffffU);
        u32 tc = (u32)(lkey & 0xffffU);
        u32 mask = av_ht_get(live_av, lkey);
        if (!mask) continue;
        if (lpol.types[st].len > 63 || lpol.types[tt].len > 63) continue;
        out_str("E:");
        out_bytes(lpol.types[st].name, lpol.types[st].len);
        out_str(",");
        out_bytes(lpol.types[tt].name, lpol.types[tt].len);
        out_str(",");
        out_u32_dec(tc);
        out_str(",");
        out_u32_hex(mask);
        out_str("\n");
        edge_count++;
    }

    out_str("COMMIT\n");
    return 0;
}

/* Fallback when no precompiled_sepolicy binary exists: scan /data/adb/modules/<mod>/sepolicy.rule for `type <name>` */
struct linux_dirent64 {
    u64 d_ino;
    i64 d_off;
    u16 d_reclen;
    u8  d_type;
    char d_name[];
};

static int is_ident_char(char c)
{
    return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-');
}

static void scan_rule_file_for_types(const char *path)
{
    u8 *buf = 0;
    size_t len = 0, p = 0;
    if (read_entire_file(path, &buf, &len) != 0)
        return;

    while (p < len) {
        size_t ls, le;
        while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r' || buf[p] == '\n'))
            p++;
        ls = p;
        while (p < len && buf[p] != '\r' && buf[p] != '\n')
            p++;
        le = p;
        if (le - ls > 6 &&
            buf[ls] == 't' && buf[ls+1] == 'y' && buf[ls+2] == 'p' && buf[ls+3] == 'e' &&
            (buf[ls+4] == ' ' || buf[ls+4] == '\t')) {
            size_t q = ls + 5;
            size_t ns, nlen;
            while (q < le && (buf[q] == ' ' || buf[q] == '\t')) q++;
            ns = q;
            while (q < le && is_ident_char((char)buf[q])) q++;
            nlen = q - ns;
            if (nlen >= 2 && nlen <= 63) {
                out_str("T:");
                out_bytes((const char *)(buf + ns), nlen);
                out_str("\n");
            }
        }
    }
    sc6(SYS_munmap, (u64)buf, 16UL * 1024UL * 1024UL, 0, 0, 0, 0);
}

static int run_module_rule_fallback(void)
{
    static const char base[] = "/data/adb/modules/";
    u8 dbuf[8192];
    i64 dfd = sc6(SYS_openat, (u64)AT_FDCWD, (u64)"/data/adb/modules", O_RDONLY | O_DIRECTORY, 0, 0, 0);
    if (dfd < 0)
        return -1;

    out_str("CLEAR\n");
    for (;;) {
        i64 nread = sc6(SYS_getdents64, (u64)dfd, (u64)dbuf, sizeof(dbuf), 0, 0, 0);
        if (nread <= 0)
            break;
        size_t pos = 0;
        while (pos < (size_t)nread) {
            struct linux_dirent64 *d = (struct linux_dirent64 *)(dbuf + pos);
            const char *name = d->d_name;
            size_t nlen = slen(name);
            if (!(nlen == 1 && name[0] == '.') && !(nlen == 2 && name[0] == '.' && name[1] == '.') && nlen < 180) {
                char pbuf[256];
                size_t blen = sizeof(base) - 1;
                mem_copy(pbuf, base, blen);
                mem_copy(pbuf + blen, name, nlen);
                mem_copy(pbuf + blen + nlen, "/disable", 9);
                if (!file_exists(pbuf)) {
                    mem_copy(pbuf + blen + nlen, "/sepolicy.rule", 15);
                    if (file_exists(pbuf))
                        scan_rule_file_for_types(pbuf);
                }
            }
            pos += d->d_reclen;
        }
    }
    sc6(SYS_close, (u64)dfd, 0, 0, 0, 0, 0);
    out_str("COMMIT\n");
    return 0;
}

static int main_impl(int argc, char **argv)
{
    const char *stock_path = 0;
    const char *live_path = "/sys/fs/selinux/policy";
    const char *apply_path = 0;

    if (argc == 3 && streq(argv[1], "--apply")) {
        apply_path = argv[2];
    } else if (argc == 5 && streq(argv[1], "--apply")) {
        apply_path = argv[2];
        stock_path = argv[3];
        live_path = argv[4];
    } else if (argc == 3) {
        stock_path = argv[1];
        live_path = argv[2];
    } else if (argc != 1) {
        err_str("usage: sepolicy-diff [--apply <sysfs_param>] [stock_pol live_pol]\n");
        return 1;
    }

    if (!stock_path)
        stock_path = find_stock_policy();

    if (stock_path) {
        if (run_binary_diff(stock_path, live_path) != 0) {
            err_str("sepolicy-diff: binary diff failed, falling back to module rules\n");
            out_len = 0;
            if (run_module_rule_fallback() != 0)
                return 3;
        }
    } else {
        if (run_module_rule_fallback() != 0) {
            err_str("sepolicy-diff: no stock precompiled_sepolicy or module rules found\n");
            return 2;
        }
    }

    if (apply_path) {
        if (apply_to_sysfs(apply_path) != 0) {
            err_str("sepolicy-diff: failed to write sysfs parameter\n");
            return 4;
        }
    } else {
        write_fd_all(1, out_buf, out_len);
    }
    return 0;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "    ldr x0, [sp]\n"
    "    add x1, sp, #8\n"
    "    bl  main_entry\n"
    "    mov x8, #94\n"
    "    svc #0\n"
);

int main_entry(long argc, char **argv)
{
    return main_impl((int)argc, argv);
}
