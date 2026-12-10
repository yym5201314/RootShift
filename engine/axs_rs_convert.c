#include "axs_rs_convert.h"
#include "axs_rs_arm64.h"
#include "axs_rs_macho.h"
#include "axs_rs_sign.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <dirent.h>

#ifdef _WIN32
#define lstat stat
#ifndef S_ISLNK
#define S_ISLNK(mode) 0
#endif
#endif

static const char *const kRoothideHints[] = {
    "libroothide", "libhide2less", "libroothidehook", "roothide", NULL
};

/* 越狱根内的系统路径，rootless 下需要加 /var/jb */
static const char *const kJbrootSystemPrefixes[] = {
    "/Library/", "/usr/", "/Applications/", "/System/Library/",
    "/bin/", "/sbin/", "/etc/", "/private/preboot/", "/var/stash/",
    "/opt/", "/cores/", "/Developer/", NULL
};

/* 真实设备路径，rootless 下原样保留 */
static const char *const kDevicePrefixes[] = {
    "/var/mobile/", "/private/var/mobile/", "/var/containers/",
    "/private/var/containers/", "/var/root/", "/private/var/root/",
    "/tmp/", "/private/tmp/", "/var/tmp/", "/dev/", "/private/etc/", NULL
};

int axs_is_roothide_lib(const char *name) {
    if (!name) return 0;
    char *low = axs_strdup(name);
    if (!low) return 0;
    axs_strlower(low);
    int hit = 0;
    for (size_t i = 0; kRoothideHints[i]; i++) {
        if (strstr(low, kRoothideHints[i])) {
            hit = 1;
            break;
        }
    }
    free(low);
    return hit;
}

int axs_classify_path(const char *path, const char *tree_root) {
    if (!path || path[0] != '/') return 2;
    if (strncmp(path, AXS_RS_ROOTLESS_ROOT "/", sizeof(AXS_RS_ROOTLESS_ROOT)) == 0 ||
        strcmp(path, AXS_RS_ROOTLESS_ROOT) == 0) {
        return 0;
    }
    for (size_t i = 0; kDevicePrefixes[i]; i++) {
        if (strncmp(path, kDevicePrefixes[i], strlen(kDevicePrefixes[i])) == 0) return 0;
    }
    if (tree_root) {
        char *rel = axs_asprintf("var/jb%s", path);
        if (rel) {
            char *cand = axs_path_join(tree_root, rel);
            if (cand) {
                int exists = axs_path_exists(cand);
                free(cand);
                free(rel);
                if (exists) return 1;
            } else {
                free(rel);
            }
        }
    }
    for (size_t i = 0; kJbrootSystemPrefixes[i]; i++) {
        if (strncmp(path, kJbrootSystemPrefixes[i], strlen(kJbrootSystemPrefixes[i])) == 0) {
            return 1;
        }
    }
    return 2;
}

/* ---------- 小工具 ---------- */

static uint64_t axs_rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void axs_wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (i * 8));
}

/* UTF-8 -> UTF-16LE，返回写入的 UTF-16 码元数；out 可为 NULL */
static size_t axs_utf8_to_utf16le(const char *s, uint8_t *out) {
    size_t units = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t c = 0;
        int extra = 0;
        if (*p < 0x80) {
            c = *p;
        } else if ((*p & 0xE0) == 0xC0) {
            c = *p & 0x1F;
            extra = 1;
        } else if ((*p & 0xF0) == 0xE0) {
            c = *p & 0x0F;
            extra = 2;
        } else if ((*p & 0xF8) == 0xF0) {
            c = *p & 0x07;
            extra = 3;
        } else {
            c = '?';
        }
        p++;
        for (int i = 0; i < extra; i++) {
            if ((*p & 0xC0) != 0x80) break;
            c = (c << 6) | (uint32_t)(*p & 0x3F);
            p++;
        }
        if (c >= 0x10000) {
            uint32_t v = c - 0x10000;
            uint16_t hi = (uint16_t)(0xD800 + (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00 + (v & 0x3FF));
            if (out) {
                out[units * 2] = (uint8_t)(hi & 0xFF);
                out[units * 2 + 1] = (uint8_t)(hi >> 8);
            }
            units++;
            if (out) {
                out[units * 2] = (uint8_t)(lo & 0xFF);
                out[units * 2 + 1] = (uint8_t)(lo >> 8);
            }
            units++;
        } else {
            if (out) {
                out[units * 2] = (uint8_t)(c & 0xFF);
                out[units * 2 + 1] = (uint8_t)(c >> 8);
            }
            units++;
        }
    }
    return units;
}

static char *axs_utf16_to_utf8(const uint8_t *data, size_t units) {
    char *out = malloc(units * 3 + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < units; i++) {
        uint32_t c = (uint32_t)data[i * 2] | ((uint32_t)data[i * 2 + 1] << 8);
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < units) {
            uint32_t c2 = (uint32_t)data[(i + 1) * 2] | ((uint32_t)data[(i + 1) * 2 + 1] << 8);
            if (c2 >= 0xDC00 && c2 <= 0xDFFF) {
                c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
                i++;
            }
        }
        if (c < 0x80) {
            out[o++] = (char)c;
        } else if (c < 0x800) {
            out[o++] = (char)(0xC0 | (c >> 6));
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out[o++] = (char)(0xE0 | (c >> 12));
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | (c >> 18));
            out[o++] = (char)(0x80 | ((c >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (c & 0x3F));
        }
    }
    out[o] = '\0';
    return out;
}

/* 读出调用点要用的 C 字符串（必须是可打印 ASCII） */
static char *axs_read_cstring(const axs_slice *sl, size_t off, size_t limit) {
    if (off >= sl->len) return NULL;
    size_t end = off;
    size_t max = off + limit;
    if (max > sl->len) max = sl->len;
    while (end < max && sl->data[end]) end++;
    if (end >= max) return NULL;
    if (end == off) return NULL;
    char *out = malloc(end - off + 1);
    if (!out) return NULL;
    memcpy(out, sl->data + off, end - off);
    out[end - off] = '\0';
    for (size_t i = 0; i < end - off; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c < 32 || c >= 127) {
            free(out);
            return NULL;
        }
    }
    return out;
}

typedef struct {
    size_t data_off;
    uint64_t length;
    int unicode;
} axs_cfstring;

static int axs_read_cfstring(const axs_slice *sl, size_t off, axs_cfstring *out) {
    if (off + 32 > sl->len) return -1;
    uint64_t flags = axs_rd64(sl->data + off + 8);
    uint64_t length = axs_rd64(sl->data + off + 24);
    if (length > 4096) return -1;
    static const uint32_t known[] = {0x7C8, 0x7D0, 0x7D8, 0x7E0, 0x7F0, 0x7F8, 0x800};
    uint32_t low32 = (uint32_t)flags;
    uint32_t low16 = (uint32_t)(flags & 0xFFFFu);
    int ok = 0;
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        if (low32 == known[i] || low16 == known[i]) {
            ok = 1;
            break;
        }
    }
    if (!ok) return -1;
    size_t data_off = 0;
    if (axs_slice_chained_target(sl, off + 16, &data_off) != 0) return -1;
    out->data_off = data_off;
    out->length = length;
    out->unicode = (flags & 0x10u) != 0;
    return 0;
}

static char *axs_decode_cfstring(const axs_slice *sl, const axs_cfstring *cf) {
    if (cf->data_off >= sl->len) return NULL;
    if (cf->unicode) {
        size_t bytes = (size_t)cf->length * 2;
        if (cf->data_off + bytes > sl->len) return NULL;
        return axs_utf16_to_utf8(sl->data + cf->data_off, (size_t)cf->length);
    }
    size_t bytes = (size_t)cf->length;
    if (cf->data_off + bytes > sl->len) return NULL;
    char *out = malloc(bytes + 1);
    if (!out) return NULL;
    memcpy(out, sl->data + cf->data_off, bytes);
    out[bytes] = '\0';
    return out;
}

/* ---------- 反推 x0 ---------- */

typedef struct {
    int kind; /* 0 无, 1 page, 2 addr, 3 mem */
    uint64_t value;
} axs_regvalue;

static axs_regvalue axs_trace_x0(const axs_slice *sl, size_t call_off) {
    axs_regvalue regs[32];
    memset(regs, 0, sizeof(regs));
    size_t start = call_off > 4 * 24 ? call_off - 4 * 24 : 0;
    for (size_t off = start; off + 4 <= call_off; off += 4) {
        uint32_t ins = (uint32_t)sl->data[off] | ((uint32_t)sl->data[off + 1] << 8) |
                       ((uint32_t)sl->data[off + 2] << 16) | ((uint32_t)sl->data[off + 3] << 24);
        uint64_t va = 0;
        if (axs_slice_off2va(sl, off, &va) != 0) continue;
        if (axs_arm64_is_adrp(ins)) {
            uint64_t page = 0;
            uint32_t rd = axs_arm64_adrp_dec(ins, va, &page);
            regs[rd].kind = 1;
            regs[rd].value = page;
        } else if (axs_arm64_is_add_imm(ins)) {
            uint32_t rd, rn, imm;
            axs_arm64_addsub_dec(ins, &rd, &rn, &imm);
            if (regs[rn].kind == 1) {
                regs[rd].kind = 2;
                regs[rd].value = regs[rn].value + imm;
            }
        } else if (axs_arm64_is_ldr_uoff(ins)) {
            uint32_t rt, rn, imm;
            axs_arm64_ldr_uoff_dec(ins, &rt, &rn, &imm);
            if (regs[rn].kind == 1 || regs[rn].kind == 2) {
                regs[rt].kind = 3;
                regs[rt].value = regs[rn].value + imm;
            }
        } else if (axs_arm64_is_ldr_literal(ins)) {
            uint32_t rt;
            uint64_t target = 0;
            axs_arm64_ldr_literal_dec(ins, va, &rt, &target);
            regs[rt].kind = 3;
            regs[rt].value = target;
        }
    }
    return regs[0];
}

typedef struct {
    int kind;        /* 0=cstr 1=cfstring */
    size_t str_off;  /* cstr 偏移 / CFString 数据偏移 */
    axs_cfstring cf;
    char *text;
} axs_resolved;

static int axs_resolve_string(const axs_slice *sl, axs_regvalue src, axs_resolved *out) {
    memset(out, 0, sizeof(*out));
    if (src.kind == 2) {
        size_t off = 0;
        if (axs_slice_va2off(sl, src.value, &off) != 0) return -1;
        axs_cfstring cf;
        if (axs_read_cfstring(sl, off, &cf) == 0) {
            char *text = axs_decode_cfstring(sl, &cf);
            if (text && *text) {
                out->kind = 1;
                out->str_off = cf.data_off;
                out->cf = cf;
                out->text = text;
                return 0;
            }
            free(text);
        }
        char *text = axs_read_cstring(sl, off, 1024);
        if (!text) return -1;
        out->kind = 0;
        out->str_off = off;
        out->text = text;
        return 0;
    }
    if (src.kind == 3) {
        size_t off = 0;
        if (axs_slice_va2off(sl, src.value, &off) != 0) return -1;
        size_t tgt = 0;
        if (axs_slice_chained_target(sl, off, &tgt) != 0) return -1;
        char *text = axs_read_cstring(sl, tgt, 1024);
        if (!text) return -1;
        out->kind = 0;
        out->str_off = tgt;
        out->text = text;
        return 0;
    }
    return -1;
}

/* ---------- 空间分配 ---------- */

typedef struct {
    size_t start;
    size_t end;
} axs_range;

typedef struct {
    axs_slice *sl;
    axs_range free_ranges[64];
    size_t nfree;
} axs_allocator;

static void axs_allocator_init(axs_allocator *al, axs_slice *sl) {
    memset(al, 0, sizeof(*al));
    al->sl = sl;
    const axs_segment *seg = NULL;
    for (size_t i = 0; i < sl->nsegs; i++) {
        if (strcmp(sl->segs[i].name, "__TEXT") == 0) {
            seg = &sl->segs[i];
            break;
        }
    }
    if (!seg) return;
    size_t seg_start = (size_t)seg->fileoff;
    size_t seg_end = (size_t)(seg->fileoff + seg->filesize);
    if (seg_end > sl->len) seg_end = sl->len;

    axs_range used[512];
    size_t nused = 0;
    for (size_t i = 0; i < sl->nsects && nused < 512; i++) {
        const axs_section *s = &sl->sects[i];
        if (strcmp(s->segname, "__TEXT") != 0) continue;
        if (s->offset == 0 && s->size == 0) continue;
        size_t st = s->offset > seg_start ? s->offset : seg_start;
        size_t en = (size_t)(s->offset + s->size);
        if (en > seg_end) en = seg_end;
        if (en > st) {
            used[nused].start = st;
            used[nused].end = en;
            nused++;
        }
    }
    /* 按起点排序 */
    for (size_t i = 1; i < nused; i++) {
        axs_range key = used[i];
        size_t j = i;
        while (j > 0 && used[j - 1].start > key.start) {
            used[j] = used[j - 1];
            j--;
        }
        used[j] = key;
    }
    size_t cur = seg_start;
    for (size_t i = 0; i < nused; i++) {
        if (used[i].start > cur && al->nfree < 64) {
            al->free_ranges[al->nfree].start = cur;
            al->free_ranges[al->nfree].end = used[i].start;
            al->nfree++;
        }
        if (used[i].end > cur) cur = used[i].end;
    }
    if (cur < seg_end && al->nfree < 64) {
        al->free_ranges[al->nfree].start = cur;
        al->free_ranges[al->nfree].end = seg_end;
        al->nfree++;
    }
}

static int axs_allocator_take(axs_allocator *al, size_t need, size_t align, size_t *out) {
    for (size_t i = 0; i < al->nfree; i++) {
        size_t start = (al->free_ranges[i].start + align - 1) & ~(align - 1);
        size_t end = al->free_ranges[i].end;
        size_t j = start;
        while (j + need <= end) {
            int zero = 1;
            for (size_t k = 0; k < need; k++) {
                if (al->sl->data[j + k]) {
                    zero = 0;
                    break;
                }
            }
            if (zero) {
                al->free_ranges[i].start = j + need;
                *out = j;
                return 0;
            }
            j += align;
        }
    }
    return -1;
}

static size_t axs_find_cfstruct_for(const axs_slice *sl, size_t str_off) {
    const axs_section *sec = axs_slice_section(sl, "__DATA", "__cfstring");
    if (!sec) sec = axs_slice_section(sl, "__DATA_CONST", "__cfstring");
    if (!sec) {
        for (size_t i = 0; i < sl->nsects; i++) {
            if (strcmp(sl->sects[i].name, "__cfstring") == 0) {
                sec = &sl->sects[i];
                break;
            }
        }
    }
    if (!sec) return (size_t)-1;
    size_t p = sec->offset;
    size_t end = (size_t)(sec->offset + sec->size);
    if (end > sl->len) end = sl->len;
    while (p + 32 <= end) {
        size_t tgt = 0;
        if (axs_slice_chained_target(sl, p + 16, &tgt) == 0 && tgt == str_off) return p;
        p += 32;
    }
    return (size_t)-1;
}

static int axs_point_to(axs_slice *sl, size_t call_off, uint64_t target_va) {
    if (call_off < 4) return 0;
    size_t off = call_off - 4;
    for (int step = 0; step < 16; step++) {
        if (off + 4 > sl->len) return 0;
        uint32_t ins = (uint32_t)sl->data[off] | ((uint32_t)sl->data[off + 1] << 8) |
                       ((uint32_t)sl->data[off + 2] << 16) | ((uint32_t)sl->data[off + 3] << 24);
        if (axs_arm64_is_add_imm(ins)) {
            uint32_t rd, rn, imm;
            axs_arm64_addsub_dec(ins, &rd, &rn, &imm);
            if (rd == 0 && rn == 0 && off >= 4) {
                size_t prev = off - 4;
                uint32_t pins = (uint32_t)sl->data[prev] | ((uint32_t)sl->data[prev + 1] << 8) |
                                ((uint32_t)sl->data[prev + 2] << 16) |
                                ((uint32_t)sl->data[prev + 3] << 24);
                if (axs_arm64_is_adrp(pins)) {
                    uint64_t va = 0, pva = 0;
                    if (axs_slice_off2va(sl, off, &va) == 0 &&
                        axs_slice_off2va(sl, prev, &pva) == 0) {
                        uint32_t new_adrp = 0, new_add = 0;
                        if (axs_arm64_adrp_enc(pins, pva, target_va, &new_adrp) == 0 &&
                            axs_arm64_add_imm_enc(ins, (uint32_t)(target_va & 0xFFFu), &new_add) == 0) {
                            sl->data[prev + 0] = (uint8_t)new_adrp;
                            sl->data[prev + 1] = (uint8_t)(new_adrp >> 8);
                            sl->data[prev + 2] = (uint8_t)(new_adrp >> 16);
                            sl->data[prev + 3] = (uint8_t)(new_adrp >> 24);
                            sl->data[off + 0] = (uint8_t)new_add;
                            sl->data[off + 1] = (uint8_t)(new_add >> 8);
                            sl->data[off + 2] = (uint8_t)(new_add >> 16);
                            sl->data[off + 3] = (uint8_t)(new_add >> 24);
                            return 1;
                        }
                    }
                }
            }
        }
        if (off < 4) break;
        off -= 4;
    }
    return 0;
}

/* ---------- jbroot 符号 ---------- */

static int axs_is_jbroot_name(const char *name) {
    if (!name) return 0;
    const char *bare = name;
    while (*bare == '_') bare++;
    if (strcmp(bare, "jbroot") == 0) return 1;
    if (strncmp(bare, "jbroot", 6) == 0) return 1;
    if (strstr(name, "6jbroot")) return 1;
    return 0;
}

typedef struct {
    size_t stub_va;
    size_t slot_off;
    int used;
} axs_stub_slot;

/* ---------- 路径改写 ---------- */

typedef struct {
    char *text;
    axs_resolved res;
    axs_regvalue src;
    size_t *calls;
    size_t ncalls, capcalls;
    size_t new_off;
} axs_group;

static int axs_rewrite_paths(axs_slice *sl, const char *rel, axs_report *rep,
                             const char *tree_root) {
    int changed = 0;

    /* 收集 jbroot 导入的调用桩 */
    axs_stub *stubs = NULL;
    size_t nstubs = 0;
    axs_slice_collect_stubs(sl, &stubs, &nstubs);
    axs_stub_slot *pairs = calloc(nstubs ? nstubs : 1, sizeof(axs_stub_slot));
    size_t npairs = 0;
    for (size_t i = 0; i < nstubs; i++) {
        size_t soff = 0;
        if (axs_slice_va2off(sl, stubs[i].target_va, &soff) != 0) continue;
        pairs[npairs].stub_va = (size_t)stubs[i].stub_va;
        pairs[npairs].slot_off = soff;
        npairs++;
    }

    size_t *stub_vas = NULL;
    size_t nstub_vas = 0, capstub_vas = 0;
    for (size_t i = 0; i < sl->nimports; i++) {
        const axs_import *imp = &sl->imports[i];
        if (!axs_is_jbroot_name(imp->name)) continue;
        for (size_t b = 0; b < sl->nbinds; b++) {
            if (sl->binds[b].idx != (uint32_t)imp->index) continue;
            for (size_t p = 0; p < npairs; p++) {
                if (pairs[p].slot_off != sl->binds[b].off) continue;
                int dup = 0;
                for (size_t q = 0; q < nstub_vas; q++) {
                    if (stub_vas[q] == pairs[p].stub_va) {
                        dup = 1;
                        break;
                    }
                }
                if (dup) continue;
                if (nstub_vas == capstub_vas) {
                    size_t cap = capstub_vas ? capstub_vas * 2 : 16;
                    size_t *grown = realloc(stub_vas, cap * sizeof(size_t));
                    if (!grown) break;
                    stub_vas = grown;
                    capstub_vas = cap;
                }
                stub_vas[nstub_vas++] = pairs[p].stub_va;
            }
        }
    }
    free(pairs);

    if (nstub_vas == 0) {
        free(stub_vas);
        free(stubs);
        return 0;
    }

    /* 扫 __text 找 bl -> stub */
    const axs_section *text = axs_slice_section(sl, "__TEXT", "__text");
    size_t *calls = NULL;
    size_t ncalls = 0, capcalls = 0;
    if (text) {
        size_t off = text->offset;
        size_t end = (size_t)(text->offset + text->size);
        if (end > sl->len) end = sl->len;
        while (off + 4 <= end) {
            uint32_t ins = (uint32_t)sl->data[off] | ((uint32_t)sl->data[off + 1] << 8) |
                           ((uint32_t)sl->data[off + 2] << 16) | ((uint32_t)sl->data[off + 3] << 24);
            if (axs_arm64_is_bl(ins)) {
                uint64_t va = 0;
                if (axs_slice_off2va(sl, off, &va) == 0) {
                    uint64_t target = axs_arm64_bl_dec(ins, va);
                    for (size_t k = 0; k < nstub_vas; k++) {
                        if (stub_vas[k] == (size_t)target) {
                            if (ncalls == capcalls) {
                                size_t cap = capcalls ? capcalls * 2 : 16;
                                size_t *grown = realloc(calls, cap * sizeof(size_t));
                                if (!grown) break;
                                calls = grown;
                                capcalls = cap;
                            }
                            calls[ncalls++] = off;
                            break;
                        }
                    }
                }
            }
            off += 4;
        }
    }
    free(stub_vas);
    free(stubs);

    if (ncalls == 0) {
        free(calls);
        axs_report_info(rep, rel, "%s 未发现 jbroot 调用点", axs_slice_arch_name(sl));
        return 0;
    }

    /* 按字符串分组 */
    axs_group *groups = calloc(ncalls ? ncalls : 1, sizeof(axs_group));
    size_t ngroups = 0;
    for (size_t i = 0; i < ncalls; i++) {
        axs_regvalue src = axs_trace_x0(sl, calls[i]);
        axs_resolved res;
        if (axs_resolve_string(sl, src, &res) != 0) {
            uint64_t va = 0;
            if (axs_slice_off2va(sl, calls[i], &va) == 0) {
                axs_report_warn(rep, rel, "%s 调用点 @%#llx 参数无法静态解析（需人工确认）",
                                axs_slice_arch_name(sl), (unsigned long long)va);
            }
            continue;
        }
        if (res.text[0] != '/') {
            free(res.text);
            continue;
        }
        int cls = axs_classify_path(res.text, tree_root);
        if (cls == 0) {
            axs_report_path(rep, axs_slice_arch_name(sl), res.text, "保留（设备路径/已带前缀）");
            free(res.text);
            continue;
        }
        if (cls == 2) {
            axs_report_warn(rep, rel, "%s 路径分类不确定，按原样保留：%s",
                            axs_slice_arch_name(sl), res.text);
            axs_report_path(rep, axs_slice_arch_name(sl), res.text, "保留（分类不确定，需人工确认）");
            free(res.text);
            continue;
        }

        axs_group *g = NULL;
        for (size_t k = 0; k < ngroups; k++) {
            if (strcmp(groups[k].text, res.text) == 0) {
                g = &groups[k];
                break;
            }
        }
        int fresh = 0;
        if (!g) {
            g = &groups[ngroups++];
            g->text = axs_strdup(res.text);
            g->res = res;
            g->src = src;
            g->new_off = (size_t)-1;
            fresh = 1;
        }
        if (!fresh) free(res.text);
        if (g->ncalls == g->capcalls) {
            size_t cap = g->capcalls ? g->capcalls * 2 : 8;
            size_t *grown = realloc(g->calls, cap * sizeof(size_t));
            if (!grown) continue;
            g->calls = grown;
            g->capcalls = cap;
        }
        g->calls[g->ncalls++] = calls[i];
    }
    free(calls);

    if (ngroups == 0) {
        free(groups);
        return 0;
    }

    axs_allocator al;
    axs_allocator_init(&al, sl);

    for (size_t gi = 0; gi < ngroups; gi++) {
        axs_group *g = &groups[gi];
        char *new_path = axs_asprintf("%s%s", AXS_RS_ROOTLESS_ROOT, g->text);
        if (!new_path) continue;

        int uni = (g->res.kind == 1 && g->res.cf.unicode);
        size_t raw_len;
        if (g->res.kind == 0) {
            raw_len = strlen(new_path) + 1;
        } else if (uni) {
            raw_len = strlen(new_path) * 2 + 2;
        } else {
            raw_len = strlen(new_path) + 1;
        }
        size_t need = (raw_len + 7) & ~(size_t)7;
        size_t target = 0;
        if (axs_allocator_take(&al, need, 8, &target) != 0) {
            axs_report_error(rep, rel, "%s 空间不足，写不下新路径：%s",
                             axs_slice_arch_name(sl), new_path);
            free(new_path);
            continue;
        }
        memset(sl->data + target, 0, need);
        size_t units = 0;
        if (g->res.kind == 0) {
            memcpy(sl->data + target, new_path, strlen(new_path));
        } else if (uni) {
            units = axs_utf8_to_utf16le(new_path, sl->data + target);
        } else {
            memcpy(sl->data + target, new_path, strlen(new_path));
            units = strlen(new_path);
        }
        g->new_off = target;

        uint64_t tva = 0;
        if (axs_slice_off2va(sl, target, &tva) != 0) {
            free(new_path);
            continue;
        }

        size_t ok = 0;
        if (g->res.kind == 0) {
            for (size_t ci = 0; ci < g->ncalls; ci++) {
                if (g->src.kind == 2) {
                    if (axs_point_to(sl, g->calls[ci], tva)) {
                        ok++;
                        axs_report_patch(rep, rel, axs_slice_arch_name(sl), "-",
                                         "路径 %s -> %s", g->text, new_path);
                    }
                } else if (g->src.kind == 3) {
                    size_t off = 0;
                    if (axs_slice_va2off(sl, g->src.value, &off) == 0 &&
                        axs_slice_set_chained_target(sl, off, target) == 0) {
                        ok++;
                        axs_report_patch(rep, rel, axs_slice_arch_name(sl), "-",
                                         "路径 %s -> %s", g->text, new_path);
                    }
                }
            }
        } else {
            size_t cf_off = axs_find_cfstruct_for(sl, g->res.str_off);
            if (cf_off == (size_t)-1) {
                axs_report_warn(rep, rel, "%s 找不到 CFString 结构，跳过：%s",
                                axs_slice_arch_name(sl), g->text);
                free(new_path);
                continue;
            }
            if (axs_slice_set_chained_target(sl, cf_off + 16, target) == 0) {
                axs_wr64(sl->data + cf_off + 24, (uint64_t)units);
                ok = g->ncalls;
                axs_report_patch(rep, rel, axs_slice_arch_name(sl), "-",
                                 "CFString 路径 %s -> %s（长度 %u）", g->text, new_path,
                                 (unsigned)units);
            }
        }

        if (ok) {
            axs_report_path(rep, axs_slice_arch_name(sl), g->text, "改写 -> %s", new_path);
            changed = 1;
        } else {
            axs_report_warn(rep, rel, "%s 新路径写好了但引用点改不动：%s",
                            axs_slice_arch_name(sl), new_path);
        }
        free(new_path);
    }

    for (size_t gi = 0; gi < ngroups; gi++) {
        free(groups[gi].text);
        free(groups[gi].calls);
        free(groups[gi].res.text);
    }
    free(groups);
    return changed;
}

/* ---------- 单个文件 ---------- */

/* 把 install name / LC_RPATH 里的 .jbroot 隐根前缀换成 /var/jb。
 * @loader_path/.jbroot/usr/lib -> /var/jb/usr/lib（换完一定变短，可原地写）。 */
static void axs_rewrite_hidden_prefix(axs_slice *sl, axs_dylib *item, axs_report *rep,
                                      const char *rel, const char *arch, const char *label,
                                      int *changed) {
    const char *jb = strstr(item->name, ".jbroot");
    if (!jb) return;
    char *newname = axs_asprintf("%s%s", AXS_RS_ROOTLESS_ROOT, jb + 7);
    if (!newname) return;
    uint32_t cmdsize = (uint32_t)sl->data[item->lc_off + 4] |
                       ((uint32_t)sl->data[item->lc_off + 5] << 8) |
                       ((uint32_t)sl->data[item->lc_off + 6] << 16) |
                       ((uint32_t)sl->data[item->lc_off + 7] << 24);
    uint32_t name_off = (uint32_t)sl->data[item->lc_off + 8] |
                        ((uint32_t)sl->data[item->lc_off + 9] << 8) |
                        ((uint32_t)sl->data[item->lc_off + 10] << 16) |
                        ((uint32_t)sl->data[item->lc_off + 11] << 24);
    size_t start = item->lc_off + name_off;
    size_t max_len = (size_t)cmdsize > name_off ? cmdsize - name_off : 0;
    if (strlen(newname) + 1 <= max_len && start + max_len <= sl->len) {
        memset(sl->data + start, 0, max_len);
        memcpy(sl->data + start, newname, strlen(newname));
        axs_report_patch(rep, rel, arch, "-", "%s %s -> %s",
                         label, item->name, newname);
        *changed = 1;
    } else {
        axs_report_warn(rep, rel, "%s 过长放不下：%s -> %s",
                        label, item->name, newname);
    }
    free(newname);
}

/* 统计 __cstring 里仍然带隐根前缀的字符串，给用户一个明确提示。 */
static void axs_report_hidden_literals(axs_slice *sl, const char *rel, axs_report *rep,
                                       const char *arch) {
    const axs_section *cstr = axs_slice_section(sl, "__TEXT", "__cstring");
    if (!cstr || cstr->size == 0) return;
    size_t start = cstr->offset;
    size_t end = start + (size_t)cstr->size;
    if (end > sl->len) end = sl->len;
    size_t hits = 0;
    char sample[96];
    sample[0] = '\0';
    for (size_t i = start; i + 9 <= end; i++) {
        if (sl->data[i] != '/') continue;
        if (i != start && sl->data[i - 1] != 0) continue;   /* 只看字符串开头 */
        if (memcmp(sl->data + i, "/.jbroot/", 9) == 0 ||
            memcmp(sl->data + i, "/.jbroot\0", 9) == 0) {
            hits++;
            if (!sample[0]) {
                size_t n = 0;
                while (i + n < end && sl->data[i + n] && n + 1 < sizeof(sample)) n++;
                memcpy(sample, sl->data + i, n);
                sample[n] = '\0';
            }
        }
    }
    if (hits) {
        axs_report_warn(rep, rel,
                        "%s 还有 %u 处运行期硬编码隐根字符串（例：%s），"
                        "dlopen/文件访问可能找不到，需人工确认",
                        arch, (unsigned)hits, sample);
    }
}

static uint32_t axs_words_at(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* 数一数 __text 里有多少处代码直接读这个 GOT 槽（adrp(+add)+ldr）。
 * 没有调用桩时只剩这种引用：读取值可能是拿去调用，也可能只是取地址/比较。
 * 一处都没有 = 死导入，弱引用被绑成 0 也不影响运行。 */
static unsigned axs_slot_refs(const axs_slice *sl, size_t slot_off) {
    const axs_section *text = axs_slice_section(sl, "__TEXT", "__text");
    if (!text) return 0;
    uint64_t slot_va = 0;
    if (axs_slice_off2va(sl, slot_off, &slot_va) != 0) return 0;
    size_t start = text->offset;
    size_t end = start + (size_t)text->size;
    if (end > sl->len) end = sl->len;
    unsigned hits = 0;
    for (size_t off = start; off + 12 <= end; off += 4) {
        uint32_t ins0 = axs_words_at(sl->data + off);
        if (!axs_arm64_is_adrp(ins0)) continue;
        uint64_t pc = 0;
        if (axs_slice_off2va(sl, off, &pc) != 0) continue;
        uint64_t page = 0;
        uint32_t rd = axs_arm64_adrp_dec(ins0, pc, &page);
        for (int k = 1; k <= 2; k++) {
            size_t o2 = off + (size_t)k * 4;
            if (o2 + 4 > end) break;
            uint32_t ins = axs_words_at(sl->data + o2);
            if (axs_arm64_is_ldr_uoff(ins)) {
                uint32_t rt = 0, rn = 0, imm = 0;
                axs_arm64_ldr_uoff_dec(ins, &rt, &rn, &imm);
                if (rn == rd && page + imm == slot_va) hits++;
                break;
            }
            if (axs_arm64_is_add_imm(ins)) {
                uint32_t rd2 = 0, rn2 = 0, v = 0;
                axs_arm64_addsub_dec(ins, &rd2, &rn2, &v);
                if (rn2 == rd && page + v == slot_va) {
                    size_t o3 = o2 + 4;
                    if (o3 + 4 <= end) {
                        uint32_t ins2 = axs_words_at(sl->data + o3);
                        if (axs_arm64_is_ldr_uoff(ins2)) {
                            uint32_t rt2 = 0, rn3 = 0, imm2 = 0;
                            axs_arm64_ldr_uoff_dec(ins2, &rt2, &rn3, &imm2);
                            if (rn3 == rd2 && imm2 == 0) hits++;
                        }
                    }
                }
            }
        }
    }
    return hits;
}

static int axs_convert_macho_file(const char *path, const char *rel, axs_report *rep,
                                  const char *tree_root, int dry) {
    size_t len = 0;
    uint8_t *data = axs_read_file(path, &len);
    if (!data) return 0;

    axs_fat fat;
    if (axs_fat_parse(&fat, data, len) != 0) {
        axs_report_warn(rep, rel, "解析失败：不是可识别的 Mach-O");
        axs_fat_free(&fat);
        free(data);
        return 0;
    }

    int changed = 0;
    for (size_t si = 0; si < fat.nslices; si++) {
        axs_slice *sl = &fat.slices[si];
        const char *arch = axs_slice_arch_name(sl);

        /* 1. 依赖链 */
        for (size_t i = 0; i < sl->ndylibs; i++) {
            axs_dylib *lib = &sl->dylibs[i];
            if (axs_is_roothide_lib(lib->name)) {
                if (lib->cmd != AXS_LC_LOAD_WEAK_DYLIB) {
                    uint8_t *p = sl->data + lib->lc_off;
                    p[0] = (uint8_t)(AXS_LC_LOAD_WEAK_DYLIB & 0xFF);
                    p[1] = (uint8_t)((AXS_LC_LOAD_WEAK_DYLIB >> 8) & 0xFF);
                    p[2] = (uint8_t)((AXS_LC_LOAD_WEAK_DYLIB >> 16) & 0xFF);
                    p[3] = (uint8_t)((AXS_LC_LOAD_WEAK_DYLIB >> 24) & 0xFF);
                    lib->cmd = AXS_LC_LOAD_WEAK_DYLIB;
                    axs_report_patch(rep, rel, arch, "-",
                                     "load command 强链接 -> 弱链接（%s）", lib->name);
                    changed = 1;
                }
            } else {
                axs_rewrite_hidden_prefix(sl, lib, rep, rel, arch, "依赖路径", &changed);
            }
        }

        /* 1b. 搜索路径：隐根包里 @loader_path/.jbroot/usr/lib 这类 LC_RPATH 必须一起改，
         * 否则 dlopen("@rpath/…") 在无根环境下找不到库，dlsym 拿到 NULL 后一处调用就崩。 */
        for (size_t i = 0; i < sl->nrpaths; i++) {
            axs_rewrite_hidden_prefix(sl, &sl->rpaths[i], rep, rel, arch, "搜索路径", &changed);
        }

        /* 1c. 残留隐根字面量：dlopen("/var/…/.jbroot/…") 这种运行期字符串不在 load command 里，
         * 改不到就只能提示，避免用户以为转换完整。 */
        axs_report_hidden_literals(sl, rel, rep, arch);

        /* 2. 路径改写（必须在改桩之前） */
        if (axs_rewrite_paths(sl, rel, rep, tree_root)) changed = 1;

        /* 3. 调用桩直通 + 按需弱化
         * 安全前提：只有把该导入的**全部**绑定槽都改成直通（ret，原样返回入参路径），
         * 才允许把它改成弱引用。弱引用在系统没有 libroot 时会被绑成空指针，
         * 初始化器里一次调用就是 PAC 空指针崩溃（黑屏 → 安全模式）。
         * 有槽改不动就保持强引用：dyld 会拒绝加载这个插件，但不会把宿主进程带崩。 */
        axs_stub *stubs = NULL;
        size_t nstubs = 0;
        axs_slice_collect_stubs(sl, &stubs, &nstubs);
        for (size_t i = 0; i < sl->nimports; i++) {
            axs_import *imp = &sl->imports[i];
            if (!axs_is_jbroot_name(imp->name)) continue;

            size_t slots = 0, direct = 0;
            for (size_t b = 0; b < sl->nbinds; b++) {
                if (sl->binds[b].idx != (uint32_t)imp->index) continue;
                slots++;
                for (size_t k = 0; k < nstubs; k++) {
                    size_t soff = 0;
                    if (axs_slice_va2off(sl, stubs[k].target_va, &soff) != 0) continue;
                    if (soff != sl->binds[b].off) continue;
                    size_t stub_off = 0;
                    if (axs_slice_va2off(sl, stubs[k].stub_va, &stub_off) != 0) continue;
                    if (stub_off + 4 > sl->len) continue;
                    uint32_t cur = (uint32_t)sl->data[stub_off] |
                                   ((uint32_t)sl->data[stub_off + 1] << 8) |
                                   ((uint32_t)sl->data[stub_off + 2] << 16) |
                                   ((uint32_t)sl->data[stub_off + 3] << 24);
                    if (!axs_arm64_is_ret(cur)) {
                        sl->data[stub_off] = (uint8_t)(AXS_ARM64_RET & 0xFF);
                        sl->data[stub_off + 1] = (uint8_t)((AXS_ARM64_RET >> 8) & 0xFF);
                        sl->data[stub_off + 2] = (uint8_t)((AXS_ARM64_RET >> 16) & 0xFF);
                        sl->data[stub_off + 3] = (uint8_t)((AXS_ARM64_RET >> 24) & 0xFF);
                        axs_report_patch(rep, rel, arch, "-", "调用桩直通（%s @%#llx）",
                                         imp->name, (unsigned long long)stubs[k].stub_va);
                        changed = 1;
                    }
                    direct++;
                    break;
                }
            }

            if (slots == 0) {
                axs_report_warn(rep, rel, "%s 没有绑定槽（可能由 dlsym 获取），保持原有链接方式",
                                imp->name);
                continue;
            }
            if (direct < slots) {
                unsigned refs = 0;
                for (size_t b = 0; b < sl->nbinds; b++) {
                    if (sl->binds[b].idx != (uint32_t)imp->index) continue;
                    refs += axs_slot_refs(sl, sl->binds[b].off);
                }
                if (imp->weak && refs == 0) {
                    axs_report_info(rep, rel,
                                    "%s %s 的绑定槽没有任何代码引用（死导入），"
                                    "弱引用被绑成 0 不影响运行",
                                    axs_slice_arch_name(sl), imp->name);
                } else if (imp->weak) {
                    axs_report_error(rep, rel,
                                     "%s %s 有 %u/%u 个绑定槽无法直通（%u 处代码直接读槽，"
                                     "不是调用桩）；它本身是弱引用，缺少 libroothide 时会被绑成 0，"
                                     "这些位置可能解引用或调用空指针，请改用其它版本或手工处理",
                                     axs_slice_arch_name(sl), imp->name,
                                     (unsigned)(slots - direct), (unsigned)slots, refs);
                } else {
                    axs_report_warn(rep, rel,
                                    "%s %s 有 %u/%u 个绑定槽无法直通，保持强引用"
                                    "（不会空指针崩溃）",
                                    axs_slice_arch_name(sl), imp->name,
                                    (unsigned)(slots - direct), (unsigned)slots);
                }
                continue;
            }
            if (!imp->weak && sl->has_chained) {
                uint8_t *p = sl->data + imp->entry_off;
                if (sl->imports_format == 3) {
                    /* dyld_chained_import_addend64: weak_import 在 bit16 */
                    p[2] |= 1;
                } else {
                    p[1] |= 1;
                }
                imp->weak = 1;
                axs_report_patch(rep, rel, arch, "-", "导入符号 %s 改为弱引用", imp->name);
                changed = 1;
            }
        }
        free(stubs);

        /* 4. 重签 */
        if (changed) axs_sign_resign(sl, rep, rel);
    }

    if (changed && !dry) {
        if (axs_write_file(path, data, len) != 0) {
            axs_report_error(rep, rel, "写入失败：%s", path);
        }
    }

    axs_fat_free(&fat);
    free(data);
    return changed;
}

/* ---------- 目录遍历 ---------- */

static void axs_walk(const char *dir, void (*fn)(const char *, const char *, void *),
                     void *ctx) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char *path = axs_path_join(dir, ent->d_name);
        if (!path) continue;
        struct stat st;
        if (lstat(path, &st) != 0) {
            free(path);
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            free(path);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            axs_walk(path, fn, ctx);
        } else if (S_ISREG(st.st_mode)) {
            if (axs_is_macho_file(path)) fn(path, dir, ctx);
        }
        free(path);
    }
    closedir(d);
}

typedef struct {
    const char *root;
    const char *tree_root;
    axs_report *rep;
    int dry;
    int files;
    int touched;
} axs_convert_ctx;

static void axs_convert_visit(const char *path, const char *dir, void *opaque) {
    (void)dir;
    axs_convert_ctx *ctx = opaque;
    const char *rel = path;
    size_t root_len = strlen(ctx->root);
    if (strncmp(path, ctx->root, root_len) == 0) {
        rel = path + root_len;
        while (*rel == '/') rel++;
    }
    ctx->files++;
    if (axs_convert_macho_file(path, rel, ctx->rep, ctx->tree_root, ctx->dry)) ctx->touched++;
}

void axs_convert_tree(const char *root, const char *tree_root, axs_report *rep,
                      int dry, int *out_files, int *out_touched) {
    axs_convert_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.root = root;
    ctx.tree_root = tree_root;
    ctx.rep = rep;
    ctx.dry = dry;
    axs_walk(root, axs_convert_visit, &ctx);
    if (out_files) *out_files = ctx.files;
    if (out_touched) *out_touched = ctx.touched;
}

/* ---------- scan ---------- */

typedef struct {
    const char *root;
    axs_report *rep;
    int files;
    int need;
} axs_scan_ctx;

static void axs_scan_visit(const char *path, const char *dir, void *opaque) {
    (void)dir;
    axs_scan_ctx *ctx = opaque;
    const char *rel = path;
    size_t root_len = strlen(ctx->root);
    if (strncmp(path, ctx->root, root_len) == 0) {
        rel = path + root_len;
        while (*rel == '/') rel++;
    }
    size_t len = 0;
    uint8_t *data = axs_read_file(path, &len);
    if (!data) return;
    axs_fat fat;
    if (axs_fat_parse(&fat, data, len) != 0) {
        axs_report_warn(ctx->rep, rel, "解析失败：不是可识别的 Mach-O");
        axs_fat_free(&fat);
        free(data);
        return;
    }
    ctx->files++;
    for (size_t si = 0; si < fat.nslices; si++) {
        axs_slice *sl = &fat.slices[si];
        const char *arch = axs_slice_arch_name(sl);

        for (size_t i = 0; i < sl->ndylibs; i++) {
            const axs_dylib *lib = &sl->dylibs[i];
            if (axs_is_roothide_lib(lib->name)) {
                ctx->need = 1;
                axs_report_info(ctx->rep, rel, "%s 隐根依赖 %s%s", arch, lib->name,
                                lib->cmd == AXS_LC_LOAD_WEAK_DYLIB ? "（弱链接）" : "（强链接）");
            } else if (strstr(lib->name, ".jbroot")) {
                ctx->need = 1;
                axs_report_info(ctx->rep, rel, "%s 隐根路径依赖 %s", arch, lib->name);
            }
        }
        for (size_t i = 0; i < sl->nimports; i++) {
            const axs_import *imp = &sl->imports[i];
            if (!axs_is_jbroot_name(imp->name)) continue;
            ctx->need = 1;
            axs_report_info(ctx->rep, rel, "%s 导入 %s%s", arch, imp->name,
                            imp->weak ? "（弱引用）" : "（强引用）");
        }
    }
    axs_fat_free(&fat);
    free(data);
}

void axs_scan_tree(const char *root, axs_report *rep, int *out_files, int *out_need) {
    axs_scan_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.root = root;
    ctx.rep = rep;
    axs_walk(root, axs_scan_visit, &ctx);
    if (out_files) *out_files = ctx.files;
    if (out_need) *out_need = ctx.need;
}

/* ---------- 反向验收 ---------- */

typedef struct {
    const char *root;
    axs_report *rep;
    int slices;
    int bad;
} axs_verify_ctx;

static void axs_verify_visit(const char *path, const char *dir, void *opaque) {
    (void)dir;
    axs_verify_ctx *ctx = opaque;
    const char *rel = path;
    size_t root_len = strlen(ctx->root);
    if (strncmp(path, ctx->root, root_len) == 0) {
        rel = path + root_len;
        while (*rel == '/') rel++;
    }
    size_t len = 0;
    uint8_t *data = axs_read_file(path, &len);
    if (!data) return;
    axs_fat fat;
    if (axs_fat_parse(&fat, data, len) != 0) {
        axs_report_error(ctx->rep, rel, "成品解析失败");
        axs_fat_free(&fat);
        free(data);
        return;
    }
    for (size_t si = 0; si < fat.nslices; si++) {
        axs_slice *sl = &fat.slices[si];
        const char *arch = axs_slice_arch_name(sl);
        ctx->slices++;
        long mismatch = 0, unknown = 0;
        axs_sign_verify(sl, &mismatch, &unknown);
        if (unknown) {
            axs_report_warn(ctx->rep, rel, "%s 未知 hashType，无法验证", arch);
        }
        if (mismatch) {
            ctx->bad++;
            axs_report_error(ctx->rep, rel, "%s 页哈希不匹配 %ld 页", arch, mismatch);
        }
        for (size_t i = 0; i < sl->ndylibs; i++) {
            const axs_dylib *lib = &sl->dylibs[i];
            if (axs_is_roothide_lib(lib->name) && lib->cmd != AXS_LC_LOAD_WEAK_DYLIB) {
                axs_report_error(ctx->rep, rel, "%s 仍有强链接隐根依赖：%s", arch, lib->name);
            }
        }
        for (size_t i = 0; i < sl->nimports; i++) {
            const axs_import *imp = &sl->imports[i];
            if (axs_is_jbroot_name(imp->name) && !imp->weak) {
                axs_report_error(ctx->rep, rel,
                                 "%s 仍有强引用符号：%s（调用点无法安全直通，故意没削弱；"
                                 "系统里没有 libroothide 时这个插件会被 dyld 拒绝加载，但不会把进程带崩）",
                                 arch, imp->name);
            }
        }
    }
    axs_fat_free(&fat);
    free(data);
}

void axs_verify_tree(const char *root, axs_report *rep, int *out_slices) {
    axs_verify_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.root = root;
    ctx.rep = rep;
    axs_walk(root, axs_verify_visit, &ctx);
    if (out_slices) *out_slices = ctx.slices;
}
