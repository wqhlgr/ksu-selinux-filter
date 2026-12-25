/*
 * sepolicy_diff.c - Zero-dependency freestanding arm64/x86_64 SELinux policy diff tool
 * Author: wqhlgr
 *
 * Compares the device's stock read-only SELinux binary policy
 * (/{odm,vendor,system,system_ext,product}/etc/selinux/precompiled_sepolicy, /sepolicy)
 * against the live kernel policy (/sys/fs/selinux/policy) and emits dynamic filter rules
 * for selinux_filter.ko:
 *   CLEAR_ALL                 (exact binary diff mode; preserves OEM stock types like `su`)
 *   T:<added_type_name>
 *   E:<stock_stype>,<stock_ttype>,<tclass_id>,<added_perm_mask_hex>
 *   COMMIT
 *
 * Also expands attribute rules and detects `typeattribute` additions via `type_attr_map`
 * (policy versions 20..34, including ver 33 compressed filename_trans), prioritizes
 * detector-sensitive domains so critical edges are never truncated, and hardens the
 * fallback mode (preserving `system_server -> system_server : process execmem`).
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

/* Cross-arch Linux syscall numbers (aarch64 production, x86_64 host unit tests) */
#if defined(__aarch64__)
#define SYS_openat      56
#define SYS_close       57
#define SYS_getdents64  61
#define SYS_read        63
#define SYS_write       64
#define SYS_exit_group  94
#define SYS_munmap      215
#define SYS_mmap        222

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
#elif defined(__x86_64__)
#define SYS_read        0
#define SYS_write       1
#define SYS_close       3
#define SYS_mmap        9
#define SYS_munmap      11
#define SYS_getdents64  217
#define SYS_exit_group  231
#define SYS_openat      257

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}
#else
#error "Unsupported architecture: only aarch64 and x86_64 are supported"
#endif

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_DIRECTORY     0x10000
#define PROT_READ       1
#define PROT_WRITE      2
#define MAP_PRIVATE     2
#define MAP_ANONYMOUS   0x20

#define MAX_OUT_TYPES   240U
#define MAX_OUT_EDGES   500U
#define MAX_SEEN_EDGES  65536U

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

static int starts_with_n(const char *a, size_t alen, const char *pfx, size_t plen)
{
    size_t i;
    if (alen < plen) return 0;
    for (i = 0; i < plen; i++)
        if (a[i] != pfx[i]) return 0;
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

/* Simple bump allocator backed by anonymous mmap (96 MB max) */
static u8 *arena_base = 0;
static size_t arena_off = 0;
static size_t arena_cap = 0;

static void *xalloc(size_t sz)
{
    sz = (sz + 7UL) & ~7UL;
    if (!arena_base) {
        arena_cap = 96UL * 1024UL * 1024UL;
        i64 p = sc6(SYS_mmap, 0, arena_cap, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1, 0);
        if (p < 0 && p > -4096)
            sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
        arena_base = (u8 *)p;
    }
    if (arena_off + sz > arena_cap || sz > arena_cap)
        sc6(SYS_exit_group, 3, 0, 0, 0, 0, 0);
    void *ptr = arena_base + arena_off;
    arena_off += sz;
    return ptr;
}

/* Read entire file into mmap buffer (works on /sys/fs/selinux/policy where fstat size may be 0) */
#define MAX_POLICY_FILE_SIZE (32UL * 1024UL * 1024UL)

static int read_entire_file(const char *path, u8 **out_buf, size_t *out_len)
{
    i64 fd = sc6(SYS_openat, (u64)AT_FDCWD, (u64)path, O_RDONLY, 0, 0, 0);
    if (fd < 0)
        return -1;

    size_t cap = MAX_POLICY_FILE_SIZE;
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
    if (r->err || r->len - r->p < 4) { r->err = 1; return 0; }
    const u8 *b = r->d + r->p;
    r->p += 4;
    return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

static u64 r_u64(struct reader *r)
{
    u64 lo = (u64)r_u32(r);
    u64 hi = (u64)r_u32(r);
    return lo | (hi << 32);
}

static u16 r_u16(struct reader *r)
{
    if (r->err || r->len - r->p < 2) { r->err = 1; return 0; }
    const u8 *b = r->d + r->p;
    r->p += 2;
    return (u16)((u16)b[0] | ((u16)b[1] << 8));
}

static const char *r_bytes(struct reader *r, size_t n)
{
    if (r->err || n > r->len - r->p) { r->err = 1; return ""; }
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
    if (items == 0 || items > 2) { r->err = 1; return; }
    (void)r_u32(r);
    if (items > 1) (void)r_u32(r);
    r_skip_ebitmap(r);
    if (items > 1) r_skip_ebitmap(r);
}

static void r_skip_context(struct reader *r, u32 ver)
{
    (void)r_u32(r); /* user */
    (void)r_u32(r); /* role */
    (void)r_u32(r); /* type */
    if (ver >= 19)
        r_skip_mls_range(r);
}

static void r_skip_constraints(struct reader *r, u32 ncons, u32 ver)
{
    u32 i, j;
    for (i = 0; i < ncons && !r->err; i++) {
        (void)r_u32(r); /* perms */
        u32 nexpr = r_u32(r);
        if (nexpr > 4096U) { r->err = 1; return; }
        for (j = 0; j < nexpr && !r->err; j++) {
            u32 et = r_u32(r);
            (void)r_u32(r); /* attr */
            (void)r_u32(r); /* op */
            if (et == 5) { /* CEXPR_NAMES */
                r_skip_ebitmap(r);
                if (ver >= 29) { /* POLICYDB_VERSION_CONSTRAINT_NAMES */
                    r_skip_ebitmap(r);
                    r_skip_ebitmap(r);
                    (void)r_u32(r);
                }
            }
        }
    }
}

static void r_skip_avtab_item(struct reader *r, u32 *out_st, u32 *out_tt, u32 *out_tc,
                              u16 *out_spec, u32 *out_datum)
{
    u16 st = r_u16(r);
    u16 tt = r_u16(r);
    u16 tc = r_u16(r);
    u16 spec = r_u16(r);
    u32 datum = 0;
    if (spec & 0x0700U) { /* AVTAB_XPERMS */
        (void)r_bytes(r, 34);
    } else {
        datum = r_u32(r);
    }
    if (out_st) *out_st = st;
    if (out_tt) *out_tt = tt;
    if (out_tc) *out_tc = tc;
    if (out_spec) *out_spec = spec;
    if (out_datum) *out_datum = datum;
}

/* Open-addressed string->id hash table (bounded probing) */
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
    u32 probe;
    for (probe = 0; probe < STR_HT_SIZE; probe++) {
        if (!ht[idx].used) {
            ht[idx].used = 1;
            ht[idx].key = k;
            ht[idx].klen = klen;
            ht[idx].val = val;
            return;
        }
        if (streq_n(ht[idx].key, ht[idx].klen, k, klen)) {
            ht[idx].val = val;
            return;
        }
        idx = (idx + 1U) & (STR_HT_SIZE - 1U);
    }
}

static int str_ht_get(const struct str_slot *ht, const char *k, u32 klen, u32 *out)
{
    u32 idx = hash_str(k, klen) & (STR_HT_SIZE - 1U);
    u32 probe;
    for (probe = 0; probe < STR_HT_SIZE; probe++) {
        if (!ht[idx].used)
            return 0;
        if (streq_n(ht[idx].key, ht[idx].klen, k, klen)) {
            if (out) *out = ht[idx].val;
            return 1;
        }
        idx = (idx + 1U) & (STR_HT_SIZE - 1U);
    }
    return 0;
}

/* AVTAB allow hash table keyed by (s_id<<32 | t_id<<16 | c_id), bounded probing */
#define AV_HT_SIZE 1048576U
struct av_slot {
    u64 key;
    u32 mask;
    u8 used;
};

static inline u64 av_key(u32 st, u32 tt, u32 tc)
{
    return ((u64)st << 32) | ((u64)tt << 16) | (u64)tc;
}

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
    u32 probe;
    for (probe = 0; probe < AV_HT_SIZE; probe++) {
        if (!ht[idx].used) {
            ht[idx].used = 1;
            ht[idx].key = key;
            ht[idx].mask = mask;
            return;
        }
        if (ht[idx].key == key) {
            ht[idx].mask |= mask;
            return;
        }
        idx = (idx + 1U) & (AV_HT_SIZE - 1U);
    }
}

static u32 av_ht_get(const struct av_slot *ht, u64 key)
{
    u32 idx = hash_u64(key) & (AV_HT_SIZE - 1U);
    u32 probe;
    for (probe = 0; probe < AV_HT_SIZE; probe++) {
        if (!ht[idx].used)
            return 0;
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
    u32 config;
    u32 ocon_num;
    u32 max_type;
    u32 max_class;
    u32 process_class;
    u32 execmem_bit;
    struct sym_entry *types;   /* indexed by 1..max_type */
    struct sym_entry *classes; /* indexed by 1..max_class */
    struct str_slot *type_by_name;
    struct str_slot *class_by_name;
    const u8 *av_start;
    size_t av_rem;
    u32 av_nel;
    /* Optional decoded type_attr_map (CSR, 1-based type/attr IDs, includes self) */
    int has_type_attr;
    u32 *t2a_off; /* length max_type + 2 */
    u32 *t2a_ids;
    u32 t2a_total;
};

static int parse_policy_header_and_syms(const u8 *buf, size_t len, struct parsed_policy *pol)
{
    struct reader r = { buf, len, 0, 0 };
    u32 i;

    if (r_u32(&r) != 0xf97cff8cU)
        return -1;
    u32 slen_sig = r_u32(&r);
    if (slen_sig > 64U) return -1;
    (void)r_bytes(&r, slen_sig);
    pol->ver = r_u32(&r);
    pol->config = r_u32(&r);
    (void)r_u32(&r); /* sym_num */
    pol->ocon_num = r_u32(&r);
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
        int is_proc = streq_n(name, klen, "process", 7);
        if (val <= cl_nprim) {
            pol->classes[val].name = name;
            pol->classes[val].len = klen;
            str_ht_put(pol->class_by_name, name, klen, val);
            if (is_proc)
                pol->process_class = val;
        }
        u32 j;
        for (j = 0; j < p_nel && !r.err; j++) {
            u32 pklen = r_u32(&r);
            u32 pval = r_u32(&r);
            const char *pname = r_bytes(&r, pklen);
            if (is_proc && pval >= 1U && pval <= 32U && streq_n(pname, pklen, "execmem", 7))
                pol->execmem_bit = 1U << (pval - 1U);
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
        if (pol->ver >= 19) {
            r_skip_mls_range(&r);
            r_skip_mls_level(&r);
        }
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

/* Decode trailing type_attr_map_array (policy versions 20..34).
 * Non-fatal on error: leaves pol->has_type_attr = 0 and caller gracefully degrades to concrete diff. */
static void parse_post_avtab_type_attr_map(struct parsed_policy *pol)
{
    if (pol->ver < 20U || pol->ver > 34U || pol->max_type == 0 || pol->ocon_num > 12U)
        return;

    struct reader r = { pol->av_start, pol->av_rem, 0, 0 };
    u32 i, j;

    /* 1. te_avtab */
    for (i = 0; i < pol->av_nel && !r.err; i++)
        r_skip_avtab_item(&r, 0, 0, 0, 0, 0);
    if (r.err) return;

    /* 2. cond_list (ver >= 16) */
    if (pol->ver >= 16U) {
        u32 cond_len = r_u32(&r);
        if (r.err || cond_len > 65536U) return;
        for (i = 0; i < cond_len && !r.err; i++) {
            (void)r_u32(&r); /* cur_state */
            u32 expr_len = r_u32(&r);
            if (r.err || expr_len > 4096U) return;
            (void)r_bytes(&r, (size_t)expr_len * 8UL);
            u32 tlen = r_u32(&r);
            for (j = 0; j < tlen && !r.err; j++)
                r_skip_avtab_item(&r, 0, 0, 0, 0, 0);
            u32 flen = r_u32(&r);
            for (j = 0; j < flen && !r.err; j++)
                r_skip_avtab_item(&r, 0, 0, 0, 0, 0);
        }
    }
    if (r.err) return;

    /* 3. role_tr */
    {
        u32 nel = r_u32(&r);
        size_t item_sz = (pol->ver >= 26U) ? 16UL : 12UL;
        if (r.err || (u64)nel * item_sz > r.len - r.p) return;
        r.p += (size_t)nel * item_sz;
    }

    /* 4. role_allow */
    {
        u32 nel = r_u32(&r);
        if (r.err || (u64)nel * 8ULL > r.len - r.p) return;
        r.p += (size_t)nel * 8UL;
    }

    /* 5. filename_trans (ver >= 25; compressed format at ver >= 33) */
    if (pol->ver >= 25U) {
        u32 nel = r_u32(&r);
        if (r.err || nel > 1048576U) return;
        if (pol->ver < 33U) {
            for (i = 0; i < nel && !r.err; i++) {
                u32 flen = r_u32(&r);
                (void)r_bytes(&r, flen);
                (void)r_bytes(&r, 16); /* stype, ttype, tclass, otype */
            }
        } else {
            for (i = 0; i < nel && !r.err; i++) {
                u32 flen = r_u32(&r);
                (void)r_bytes(&r, flen);
                (void)r_u32(&r); /* ttype */
                (void)r_u32(&r); /* tclass */
                u32 ndatum = r_u32(&r);
                if (r.err || ndatum > 65536U) return;
                for (j = 0; j < ndatum && !r.err; j++) {
                    r_skip_ebitmap(&r);
                    (void)r_u32(&r); /* otype */
                }
            }
        }
    }
    if (r.err) return;

    /* 6. ocontexts (0..ocon_num-1) */
    for (i = 0; i < pol->ocon_num && !r.err; i++) {
        u32 nel = r_u32(&r);
        if (r.err || nel > 262144U) return;
        for (j = 0; j < nel && !r.err; j++) {
            switch (i) {
            case 0: /* OCON_ISID */
                (void)r_u32(&r);
                r_skip_context(&r, pol->ver);
                break;
            case 1: /* OCON_FS */
            case 5: /* OCON_NETIF */
            {
                u32 sl = r_u32(&r);
                (void)r_bytes(&r, sl);
                r_skip_context(&r, pol->ver);
                r_skip_context(&r, pol->ver);
                break;
            }
            case 2: /* OCON_PORT */
                (void)r_bytes(&r, 12);
                r_skip_context(&r, pol->ver);
                break;
            case 3: /* OCON_NODE */
                (void)r_bytes(&r, 8);
                r_skip_context(&r, pol->ver);
                break;
            case 4: /* OCON_FSUSE */
            {
                (void)r_u32(&r); /* behavior */
                u32 sl = r_u32(&r);
                (void)r_bytes(&r, sl);
                r_skip_context(&r, pol->ver);
                break;
            }
            case 6: /* OCON_NODE6 */
                (void)r_bytes(&r, 32);
                r_skip_context(&r, pol->ver);
                break;
            case 7: /* OCON_IBPKEY */
                (void)r_bytes(&r, 16);
                r_skip_context(&r, pol->ver);
                break;
            case 8: /* OCON_IBENDPORT: u32 len, u32 port, char[len], context */
            {
                u32 sl = r_u32(&r);
                (void)r_u32(&r); /* port */
                (void)r_bytes(&r, sl);
                r_skip_context(&r, pol->ver);
                break;
            }
            default:
                return;
            }
        }
    }
    if (r.err) return;

    /* 7. genfs */
    {
        u32 n_fs = r_u32(&r);
        if (r.err || n_fs > 65536U) return;
        for (i = 0; i < n_fs && !r.err; i++) {
            u32 fsl = r_u32(&r);
            (void)r_bytes(&r, fsl);
            u32 n_ent = r_u32(&r);
            if (r.err || n_ent > 262144U) return;
            for (j = 0; j < n_ent && !r.err; j++) {
                u32 nl = r_u32(&r);
                (void)r_bytes(&r, nl);
                (void)r_u32(&r); /* sclass */
                r_skip_context(&r, pol->ver);
            }
        }
    }
    if (r.err) return;

    /* 8. range_trans (ver >= 19) */
    if (pol->ver >= 19U) {
        u32 nel = r_u32(&r);
        if (r.err || nel > 262144U) return;
        for (i = 0; i < nel && !r.err; i++) {
            (void)r_bytes(&r, (pol->ver >= 21U) ? 12UL : 8UL);
            r_skip_mls_range(&r);
        }
    }
    if (r.err) return;

    /* 9. type_attr_map_array (max_type ebitmaps, 0-based bits -> 1-based IDs) */
    size_t saved_p = r.p;
    u32 total = 0;
    for (i = 1; i <= pol->max_type && !r.err; i++) {
        (void)r_u32(&r); /* mapsize */
        (void)r_u32(&r); /* highbit */
        u32 cnt = r_u32(&r);
        if (r.err || (u64)cnt * 12ULL > r.len - r.p) return;
        int has_self = 0;
        for (j = 0; j < cnt; j++) {
            u32 startbit = r_u32(&r);
            u64 map = r_u64(&r);
            while (map) {
                u32 bit = (u32)__builtin_ctzll(map);
                u32 aid = startbit + bit + 1U;
                if (aid >= 1U && aid <= pol->max_type) {
                    if (aid == i) has_self = 1;
                    total++;
                }
                map &= (map - 1ULL);
            }
        }
        if (!has_self) total++;
    }
    if (r.err) return;

    /* Sanity: type_attr_map_array should reach end of policy cleanly */
    if (r.p != r.len) return;

    u32 *t2a_off = (u32 *)xalloc((pol->max_type + 2U) * sizeof(u32));
    u32 *t2a_ids = (u32 *)xalloc((total + 1U) * sizeof(u32));
    u32 cur = 0;
    r.p = saved_p;
    r.err = 0;

    for (i = 1; i <= pol->max_type && !r.err; i++) {
        t2a_off[i] = cur;
        (void)r_u32(&r); /* mapsize */
        (void)r_u32(&r); /* highbit */
        u32 cnt = r_u32(&r);
        int has_self = 0;
        for (j = 0; j < cnt; j++) {
            u32 startbit = r_u32(&r);
            u64 map = r_u64(&r);
            while (map) {
                u32 bit = (u32)__builtin_ctzll(map);
                u32 aid = startbit + bit + 1U;
                if (aid >= 1U && aid <= pol->max_type && cur < total) {
                    if (aid == i) has_self = 1;
                    t2a_ids[cur++] = aid;
                }
                map &= (map - 1ULL);
            }
        }
        if (!has_self && cur < total)
            t2a_ids[cur++] = i;
    }
    t2a_off[pol->max_type + 1U] = cur;

    pol->t2a_off = t2a_off;
    pol->t2a_ids = t2a_ids;
    pol->t2a_total = cur;
    pol->has_type_attr = 1;
}

/* Output builder */
static char out_buf[131072];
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

static void out_edge_line(const struct parsed_policy *lpol, u32 st, u32 tt, u32 tc, u32 mask)
{
    if (!mask) return;
    if (st > lpol->max_type || tt > lpol->max_type) return;
    if (lpol->types[st].len > 63 || lpol->types[tt].len > 63) return;
    out_str("E:");
    out_bytes(lpol->types[st].name, lpol->types[st].len);
    out_str(",");
    out_bytes(lpol->types[tt].name, lpol->types[tt].len);
    out_str(",");
    out_u32_dec(tc);
    out_str(",");
    out_u32_hex(mask);
    out_str("\n");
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
        "/sepolicy",
        0
    };
    int i;
    for (i = 0; candidates[i]; i++) {
        if (file_exists(candidates[i]))
            return candidates[i];
    }
    return 0;
}

static int is_priority_type(const char *name, u32 len)
{
    if (!name || len == 0) return 0;
    switch (len) {
    case 2:
        if (streq_n(name, len, "su", 2)) return 1;
        break;
    case 4:
        if (streq_n(name, len, "init", 4) ||
            streq_n(name, len, "adbd", 4) ||
            streq_n(name, len, "artd", 4)) return 1;
        break;
    case 5:
        if (streq_n(name, len, "shell", 5)) return 1;
        break;
    case 6:
        if (streq_n(name, len, "zygote", 6)) return 1;
        break;
    case 7:
        if (streq_n(name, len, "dex2oat", 7)) return 1;
        break;
    case 8:
        if (streq_n(name, len, "installd", 8)) return 1;
        break;
    case 9:
        if (streq_n(name, len, "unlabeled", 9)) return 1;
        break;
    case 10:
        if (streq_n(name, len, "app_zygote", 10)) return 1;
        break;
    case 11:
        if (streq_n(name, len, "system_file", 11)) return 1;
        break;
    case 13:
        if (streq_n(name, len, "system_server", 13) ||
            streq_n(name, len, "apk_data_file", 13) ||
            streq_n(name, len, "adb_data_file", 13)) return 1;
        break;
    case 14:
        if (streq_n(name, len, "servicemanager", 14) ||
            streq_n(name, len, "webview_zygote", 14)) return 1;
        break;
    case 15:
        if (streq_n(name, len, "system_lib_file", 15)) return 1;
        break;
    default:
        break;
    }
    if (starts_with_n(name, len, "untrusted_app", 13) ||
        starts_with_n(name, len, "isolated_app", 12))
        return 1;
    return 0;
}

/* Record helper for diff edges (deduped in diff_av hash table) */
struct edge_acc {
    struct av_slot *map;
    u64 *keys;
    u32 cnt;
};

static void record_diff_edge(struct edge_acc *acc, u32 st, u32 tt, u32 tc, u32 mask)
{
    if (!mask) return;
    u64 lkey = av_key(st, tt, tc);
    if (av_ht_get(acc->map, lkey) == 0 && acc->cnt < MAX_SEEN_EDGES)
        acc->keys[acc->cnt++] = lkey;
    av_ht_or(acc->map, lkey, mask);
}

/* Compute all permissions effectively granted to stock (sst, stt, stc) including attributes */
static u32 eval_stock_effective(const struct parsed_policy *spol,
                                const struct av_slot *stock_av,
                                const u8 *stock_src_used,
                                u32 sst, u32 stt, u32 stc)
{
    if (!spol->has_type_attr || sst == 0 || sst > spol->max_type ||
        stt == 0 || stt > spol->max_type)
        return av_ht_get(stock_av, av_key(sst, stt, stc));

    u32 mask = 0;
    u32 i, j;
    u32 s_beg = spol->t2a_off[sst], s_end = spol->t2a_off[sst + 1U];
    u32 t_beg = spol->t2a_off[stt], t_end = spol->t2a_off[stt + 1U];
    for (i = s_beg; i < s_end; i++) {
        u32 sa = spol->t2a_ids[i];
        if (sa > spol->max_type || !stock_src_used[sa]) continue;
        for (j = t_beg; j < t_end; j++) {
            u32 ta = spol->t2a_ids[j];
            mask |= av_ht_get(stock_av, av_key(sa, ta, stc));
        }
    }
    return mask;
}

static int stock_type_has_attr(const struct parsed_policy *spol, u32 sst, u32 sattr)
{
    u32 i;
    if (sst == 0 || sst > spol->max_type) return 0;
    for (i = spol->t2a_off[sst]; i < spol->t2a_off[sst + 1U]; i++) {
        if (spol->t2a_ids[i] == sattr)
            return 1;
    }
    return 0;
}

static int attr_contains_member(const u32 *off, const u32 *ids, u32 aid, u32 member)
{
    u32 i;
    for (i = off[aid]; i < off[aid + 1U]; i++) {
        if (ids[i] == member)
            return 1;
    }
    return 0;
}

/* Parse stock & live policies and emit CLEAR_ALL / T:... / E:... / COMMIT */
static int run_binary_diff(const char *stock_path, const char *live_path)
{
    u8 *sbuf = 0, *lbuf = 0;
    size_t slen_b = 0, llen_b = 0;
    struct parsed_policy spol, lpol;
    u32 i, j;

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

    /* Decode type_attr_map for attribute / typeattribute equivalence (non-fatal if unsupported) */
    parse_post_avtab_type_attr_map(&spol);
    parse_post_avtab_type_attr_map(&lpol);
    int use_attrs = (spol.has_type_attr && lpol.has_type_attr);

    /* Exact binary diff mode: clear baseline so stock-present types (e.g. OEM stock `su`)
     * are not falsely turned into -EINVAL; only truly added types (T_live - T_stock) and
     * added stock->stock allow bits (AVTAB_live - AVTAB_stock, including attribute expansion)
     * are filtered. */
    out_str("CLEAR_ALL\n");

    /* 1. Map live type/attr ID -> stock type/attr ID (0 means ADDED in live) */
    u32 *l2s_type = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
    mem_zero(l2s_type, (lpol.max_type + 2U) * sizeof(u32));
    u8 *l_prio = (u8 *)xalloc((lpol.max_type + 2U));
    mem_zero(l_prio, lpol.max_type + 2U);

    u32 added_count = 0;
    for (i = 1; i <= lpol.max_type; i++) {
        if (!lpol.types[i].name || lpol.types[i].len == 0)
            continue;
        if (!(lpol.types[i].props & 2U))
            l_prio[i] = (u8)is_priority_type(lpol.types[i].name, lpol.types[i].len);
        u32 sid = 0;
        if (str_ht_get(spol.type_by_name, lpol.types[i].name, lpol.types[i].len, &sid)) {
            l2s_type[i] = sid;
        } else {
            l2s_type[i] = 0;
            /* Emit every added concrete type (not attribute) */
            if (!(lpol.types[i].props & 2U) && lpol.types[i].len >= 2 && lpol.types[i].len <= 63) {
                if (added_count < MAX_OUT_TYPES) {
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

    /* 2. Build stock AVTAB_ALLOWED map for ALL types & attributes */
    struct av_slot *stock_av = (struct av_slot *)xalloc(AV_HT_SIZE * sizeof(struct av_slot));
    mem_zero(stock_av, AV_HT_SIZE * sizeof(struct av_slot));
    u8 *stock_src_used = (u8 *)xalloc(spol.max_type + 2U);
    mem_zero(stock_src_used, spol.max_type + 2U);
    {
        struct reader r = { spol.av_start, spol.av_rem, 0, 0 };
        for (i = 0; i < spol.av_nel && !r.err; i++) {
            u32 st = 0, tt = 0, tc = 0, datum = 0;
            u16 spec = 0;
            r_skip_avtab_item(&r, &st, &tt, &tc, &spec, &datum);
            if (spec == 0x0001U && st <= spol.max_type && tt <= spol.max_type) {
                av_ht_or(stock_av, av_key(st, tt, tc), datum);
                stock_src_used[st] = 1;
            }
        }
    }

    /* Prepare reverse index: live attr -> concrete stock-present member live IDs */
    u32 *am_off = 0, *am_ids = 0;
    u32 *gm_off = 0, *gm_ids = 0;
    u8 *has_gained = 0;
    u32 total_gained = 0;

    if (use_attrs) {
        u32 *am_cnt = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
        mem_zero(am_cnt, (lpol.max_type + 2U) * sizeof(u32));
        u32 *gm_cnt = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
        mem_zero(gm_cnt, (lpol.max_type + 2U) * sizeof(u32));
        has_gained = (u8 *)xalloc(lpol.max_type + 2U);
        mem_zero(has_gained, lpol.max_type + 2U);

        u32 am_total = 0;
        for (i = 1; i <= lpol.max_type; i++) {
            /* Only concrete types that already exist in stock */
            if (!l2s_type[i] || (lpol.types[i].props & 2U)) continue;
            u32 sst = l2s_type[i];
            for (j = lpol.t2a_off[i]; j < lpol.t2a_off[i + 1U]; j++) {
                u32 la = lpol.t2a_ids[j];
                if (la < 1U || la > lpol.max_type) continue;
                am_cnt[la]++;
                am_total++;
                if (la != i) {
                    u32 sa = l2s_type[la];
                    if (!sa || !stock_type_has_attr(&spol, sst, sa)) {
                        gm_cnt[la]++;
                        has_gained[la] = 1;
                        total_gained++;
                    }
                }
            }
        }

        am_off = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
        am_ids = (u32 *)xalloc((am_total + 1U) * sizeof(u32));
        gm_off = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
        gm_ids = (u32 *)xalloc((total_gained + 1U) * sizeof(u32));

        u32 *am_cur = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
        u32 *gm_cur = (u32 *)xalloc((lpol.max_type + 2U) * sizeof(u32));
        u32 pos_a = 0, pos_g = 0;
        for (i = 1; i <= lpol.max_type; i++) {
            am_off[i] = pos_a;
            am_cur[i] = pos_a;
            pos_a += am_cnt[i];
            gm_off[i] = pos_g;
            gm_cur[i] = pos_g;
            pos_g += gm_cnt[i];
        }
        am_off[lpol.max_type + 1U] = pos_a;
        gm_off[lpol.max_type + 1U] = pos_g;

        for (i = 1; i <= lpol.max_type; i++) {
            if (!l2s_type[i] || (lpol.types[i].props & 2U)) continue;
            u32 sst = l2s_type[i];
            for (j = lpol.t2a_off[i]; j < lpol.t2a_off[i + 1U]; j++) {
                u32 la = lpol.t2a_ids[j];
                if (la < 1U || la > lpol.max_type) continue;
                am_ids[am_cur[la]++] = i;
                if (la != i) {
                    u32 sa = l2s_type[la];
                    if (!sa || !stock_type_has_attr(&spol, sst, sa))
                        gm_ids[gm_cur[la]++] = i;
                }
            }
        }
    }

    /* 3. Diff accumulator */
    struct edge_acc acc;
    acc.map = (struct av_slot *)xalloc(AV_HT_SIZE * sizeof(struct av_slot));
    mem_zero(acc.map, AV_HT_SIZE * sizeof(struct av_slot));
    acc.keys = (u64 *)xalloc((size_t)MAX_SEEN_EDGES * sizeof(u64));
    acc.cnt = 0;

    /* Pass 1: live AVTAB_ALLOWED increments (concrete + attribute expansion) */
    {
        struct reader r = { lpol.av_start, lpol.av_rem, 0, 0 };
        for (i = 0; i < lpol.av_nel && !r.err; i++) {
            u32 st = 0, tt = 0, tc = 0, datum = 0;
            u16 spec = 0;
            r_skip_avtab_item(&r, &st, &tt, &tc, &spec, &datum);
            if (spec != 0x0001U || !datum) continue;
            if (st > lpol.max_type || tt > lpol.max_type || tc > lpol.max_class) continue;

            u32 stc = l2s_class[tc];
            if (!stc) continue;

            int st_is_attr = (lpol.types[st].props & 2U) ? 1 : 0;
            int tt_is_attr = (lpol.types[tt].props & 2U) ? 1 : 0;
            u32 sst = l2s_type[st];
            u32 stt = l2s_type[tt];

            /* Skip rules involving added concrete types (already blocked by T:) */
            if ((!st_is_attr && !sst) || (!tt_is_attr && !stt))
                continue;

            u32 raw_stock = (sst && stt) ? av_ht_get(stock_av, av_key(sst, stt, stc)) : 0;
            u32 raw_diff = datum & ~raw_stock;
            if (!raw_diff) continue;

            if (!st_is_attr && !tt_is_attr) {
                /* Concrete -> concrete: subtract any permission already granted via stock attributes */
                u32 eff_stock = use_attrs
                    ? eval_stock_effective(&spol, stock_av, stock_src_used, sst, stt, stc)
                    : raw_stock;
                u32 diff_bits = raw_diff & ~eff_stock;
                if (diff_bits)
                    record_diff_edge(&acc, st, tt, tc, diff_bits);
            } else if (use_attrs) {
                /* Attribute rule added or expanded in live policy */
                u32 s_beg = am_off[st], s_end = am_off[st + 1U];
                u32 t_beg = am_off[tt], t_end = am_off[tt + 1U];
                u32 s_cnt = s_end - s_beg;
                u32 t_cnt = t_end - t_beg;
                if (s_cnt == 0 || t_cnt == 0) continue;

                if ((u64)s_cnt * (u64)t_cnt <= 4096ULL) {
                    u32 a, b;
                    for (a = s_beg; a < s_end; a++) {
                        u32 sm = am_ids[a];
                        u32 sm_s = l2s_type[sm];
                        for (b = t_beg; b < t_end; b++) {
                            u32 tm = am_ids[b];
                            u32 eff_stock = eval_stock_effective(
                                &spol, stock_av, stock_src_used, sm_s, l2s_type[tm], stc);
                            u32 diff_bits = raw_diff & ~eff_stock;
                            if (diff_bits)
                                record_diff_edge(&acc, sm, tm, tc, diff_bits);
                        }
                    }
                } else {
                    /* Wide attribute (e.g. domain): check self + priority combinations */
                    u32 a, b;
                    for (a = s_beg; a < s_end; a++) {
                        u32 sm = am_ids[a];
                        if (!l_prio[sm] && t_cnt > 32U) continue;
                        u32 sm_s = l2s_type[sm];
                        for (b = t_beg; b < t_end; b++) {
                            u32 tm = am_ids[b];
                            if (l_prio[sm]) {
                                if (tm != sm && !l_prio[tm] && t_cnt > 32U) continue;
                            } else {
                                if (!l_prio[tm] || s_cnt > 32U) continue;
                            }
                            u32 eff_stock = eval_stock_effective(
                                &spol, stock_av, stock_src_used, sm_s, l2s_type[tm], stc);
                            u32 diff_bits = raw_diff & ~eff_stock;
                            if (diff_bits)
                                record_diff_edge(&acc, sm, tm, tc, diff_bits);
                        }
                    }
                }
            }
        }
    }

    /* Pass 2: typeattribute additions (even when avtab rule itself is unchanged) */
    if (use_attrs && total_gained > 0) {
        struct reader r = { lpol.av_start, lpol.av_rem, 0, 0 };
        for (i = 0; i < lpol.av_nel && !r.err; i++) {
            u32 st = 0, tt = 0, tc = 0, datum = 0;
            u16 spec = 0;
            r_skip_avtab_item(&r, &st, &tt, &tc, &spec, &datum);
            if (spec != 0x0001U || !datum) continue;
            if (st > lpol.max_type || tt > lpol.max_type || tc > lpol.max_class) continue;
            if (!has_gained[st] && !has_gained[tt]) continue;

            u32 stc = l2s_class[tc];
            if (!stc) continue;

            u32 s_beg = am_off[st], s_end = am_off[st + 1U];
            u32 t_beg = am_off[tt], t_end = am_off[tt + 1U];
            u32 s_cnt = s_end - s_beg;
            u32 t_cnt = t_end - t_beg;
            if (s_cnt == 0 || t_cnt == 0) continue;

            if (has_gained[st]) {
                u32 a, b;
                for (a = gm_off[st]; a < gm_off[st + 1U]; a++) {
                    u32 sm = gm_ids[a];
                    u32 sm_s = l2s_type[sm];
                    if (t_cnt <= 256U || attr_contains_member(am_off, am_ids, tt, sm)) {
                        if (t_cnt <= 256U) {
                            for (b = t_beg; b < t_end; b++) {
                                u32 tm = am_ids[b];
                                u32 eff = eval_stock_effective(
                                    &spol, stock_av, stock_src_used, sm_s, l2s_type[tm], stc);
                                u32 d = datum & ~eff;
                                if (d) record_diff_edge(&acc, sm, tm, tc, d);
                            }
                        } else {
                            /* Self edge first for wide target attribute */
                            u32 eff_self = eval_stock_effective(
                                &spol, stock_av, stock_src_used, sm_s, sm_s, stc);
                            u32 ds = datum & ~eff_self;
                            if (ds) record_diff_edge(&acc, sm, sm, tc, ds);
                            for (b = t_beg; b < t_end; b++) {
                                u32 tm = am_ids[b];
                                if (tm == sm || !l_prio[tm]) continue;
                                u32 eff = eval_stock_effective(
                                    &spol, stock_av, stock_src_used, sm_s, l2s_type[tm], stc);
                                u32 d = datum & ~eff;
                                if (d) record_diff_edge(&acc, sm, tm, tc, d);
                            }
                        }
                    } else {
                        for (b = t_beg; b < t_end; b++) {
                            u32 tm = am_ids[b];
                            if (!l_prio[tm]) continue;
                            u32 eff = eval_stock_effective(
                                &spol, stock_av, stock_src_used, sm_s, l2s_type[tm], stc);
                            u32 d = datum & ~eff;
                            if (d) record_diff_edge(&acc, sm, tm, tc, d);
                        }
                    }
                }
            }

            if (has_gained[tt]) {
                u32 a, b;
                for (b = gm_off[tt]; b < gm_off[tt + 1U]; b++) {
                    u32 tm = gm_ids[b];
                    u32 tm_s = l2s_type[tm];
                    if (s_cnt <= 256U) {
                        for (a = s_beg; a < s_end; a++) {
                            u32 sm = am_ids[a];
                            u32 eff = eval_stock_effective(
                                &spol, stock_av, stock_src_used, l2s_type[sm], tm_s, stc);
                            u32 d = datum & ~eff;
                            if (d) record_diff_edge(&acc, sm, tm, tc, d);
                        }
                    } else {
                        if (attr_contains_member(am_off, am_ids, st, tm)) {
                            u32 eff_self = eval_stock_effective(
                                &spol, stock_av, stock_src_used, tm_s, tm_s, stc);
                            u32 ds = datum & ~eff_self;
                            if (ds) record_diff_edge(&acc, tm, tm, tc, ds);
                        }
                        for (a = s_beg; a < s_end; a++) {
                            u32 sm = am_ids[a];
                            if (sm == tm || !l_prio[sm]) continue;
                            u32 eff = eval_stock_effective(
                                &spol, stock_av, stock_src_used, l2s_type[sm], tm_s, stc);
                            u32 d = datum & ~eff;
                            if (d) record_diff_edge(&acc, sm, tm, tc, d);
                        }
                    }
                }
            }
        }
    }

    /* Pass 3: emit edges with priority domains first (up to MAX_OUT_EDGES) */
    u32 emitted = 0;
    int pass;
    for (pass = 0; pass < 2 && emitted < MAX_OUT_EDGES; pass++) {
        for (i = 0; i < acc.cnt && emitted < MAX_OUT_EDGES; i++) {
            u64 lkey = acc.keys[i];
            u32 st = (u32)(lkey >> 32);
            u32 tt = (u32)((lkey >> 16) & 0xffffU);
            u32 tc = (u32)(lkey & 0xffffU);
            int prio = (l_prio[st] || l_prio[tt]) ? 1 : 0;
            if ((pass == 0 && !prio) || (pass == 1 && prio))
                continue;
            u32 mask = av_ht_get(acc.map, lkey);
            if (!mask) continue;
            if (lpol.types[st].len > 63 || lpol.types[tt].len > 63) continue;
            out_edge_line(&lpol, st, tt, tc, mask);
            emitted++;
        }
    }

    out_str("COMMIT\n");
    return 0;
}

/* Fallback when no precompiled_sepolicy binary exists: scan /data/adb/modules/<mod>/sepolicy.rule
 * for `type <name>`, and always preserve `system_server -> system_server : process execmem`. */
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
    sc6(SYS_munmap, (u64)buf, MAX_POLICY_FILE_SIZE, 0, 0, 0, 0);
}

static int run_module_rule_fallback(const char *live_path)
{
    static const char base[] = "/data/adb/modules/";
    u8 dbuf[8192];
    u32 pcls = 2U;
    u32 execmem_bit = 0x02000000U;

    /* Try reading exact process class ID and execmem bit from live policy */
    if (live_path) {
        u8 *lbuf = 0;
        size_t llen = 0;
        if (read_entire_file(live_path, &lbuf, &llen) == 0) {
            struct parsed_policy lpol;
            mem_zero(&lpol, sizeof(lpol));
            if (parse_policy_header_and_syms(lbuf, llen, &lpol) == 0) {
                if (lpol.process_class) pcls = lpol.process_class;
                if (lpol.execmem_bit) execmem_bit = lpol.execmem_bit;
            }
            sc6(SYS_munmap, (u64)lbuf, MAX_POLICY_FILE_SIZE, 0, 0, 0, 0);
        }
    }

    out_str("CLEAR\n");

    i64 dfd = sc6(SYS_openat, (u64)AT_FDCWD, (u64)"/data/adb/modules", O_RDONLY | O_DIRECTORY, 0, 0, 0);
    if (dfd >= 0) {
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
    }

    /* Always preserve critical dirty edge mask even in fallback mode */
    out_str("E:system_server,system_server,");
    out_u32_dec(pcls);
    out_str(",");
    out_u32_hex(execmem_bit);
    out_str("\n");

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
            if (run_module_rule_fallback(live_path) != 0)
                return 3;
        }
    } else {
        if (run_module_rule_fallback(live_path) != 0) {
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

#if defined(__aarch64__)
__asm__(
    ".global _start\n"
    "_start:\n"
    "    ldr x0, [sp]\n"
    "    add x1, sp, #8\n"
    "    bl  main_entry\n"
    "    mov x8, #94\n"
    "    svc #0\n"
);
#elif defined(__x86_64__)
__asm__(
    ".global _start\n"
    "_start:\n"
    "    mov (%rsp), %rdi\n"
    "    lea 8(%rsp), %rsi\n"
    "    and $-16, %rsp\n"
    "    call main_entry\n"
    "    mov %eax, %edi\n"
    "    mov $231, %eax\n"
    "    syscall\n"
);
#endif

int main_entry(long argc, char **argv)
{
    return main_impl((int)argc, argv);
}
