#include "axs_rs_macho.h"
#include "axs_rs_arm64.h"

#include <stdlib.h>
#include <string.h>

/* ---------- 小端/大端读取 ---------- */

static uint32_t axs_rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t axs_rd64le(const uint8_t *p) {
    return (uint64_t)axs_rd32le(p) | ((uint64_t)axs_rd32le(p + 4) << 32);
}

static uint32_t axs_rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t axs_rd64be(const uint8_t *p) {
    return ((uint64_t)axs_rd32be(p) << 32) | (uint64_t)axs_rd32be(p + 4);
}

static void axs_wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void axs_wr64le(uint8_t *p, uint64_t v) {
    axs_wr32le(p, (uint32_t)v);
    axs_wr32le(p + 4, (uint32_t)(v >> 32));
}

static void axs_copy_name(char out[17], const uint8_t *src) {
    size_t i = 0;
    for (; i < 16; i++) {
        out[i] = (char)src[i];
        if (!src[i]) break;
    }
    if (i == 16) out[16] = '\0';
    else {
        for (; i < 17; i++) out[i] = '\0';
    }
}

/* ---------- 动态数组 ---------- */

static int axs_grow(void **ptr, size_t *cap, size_t need, size_t item) {
    if (need <= *cap) return 0;
    size_t next = *cap ? *cap * 2 : 16;
    while (next < need) next *= 2;
    void *grown = realloc(*ptr, next * item);
    if (!grown) return -1;
    *ptr = grown;
    *cap = next;
    return 0;
}

/* ---------- 地址换算 ---------- */

int axs_slice_va2off(const axs_slice *sl, uint64_t va, size_t *out) {
    for (size_t i = 0; i < sl->nsegs; i++) {
        const axs_segment *seg = &sl->segs[i];
        if (va >= seg->vmaddr && va < seg->vmaddr + seg->vmsize) {
            uint64_t off = va - seg->vmaddr + seg->fileoff;
            if (off < sl->len) {
                if (out) *out = (size_t)off;
                return 0;
            }
        }
    }
    return -1;
}

int axs_slice_off2va(const axs_slice *sl, size_t off, uint64_t *out) {
    uint64_t o = (uint64_t)off;
    for (size_t i = 0; i < sl->nsegs; i++) {
        const axs_segment *seg = &sl->segs[i];
        if (o >= seg->fileoff && o < seg->fileoff + seg->filesize) {
            if (out) *out = o - seg->fileoff + seg->vmaddr;
            return 0;
        }
    }
    return -1;
}

const axs_section *axs_slice_section(const axs_slice *sl, const char *seg, const char *sect) {
    for (size_t i = 0; i < sl->nsects; i++) {
        const axs_section *s = &sl->sects[i];
        if (seg && strcmp(s->segname, seg) != 0) continue;
        if (sect && strcmp(s->name, sect) != 0) continue;
        return s;
    }
    return NULL;
}

int axs_slice_is_arm64e(const axs_slice *sl) {
    return (sl->cpusubtype & 0xFFu) == 2u;
}

const char *axs_slice_arch_name(const axs_slice *sl) {
    return axs_slice_is_arm64e(sl) ? "arm64e" : "arm64";
}

uint64_t axs_slice_base_va(const axs_slice *sl) {
    return sl->nsegs ? sl->segs[0].vmaddr : 0;
}

/* ---------- chained fixups ---------- */

static int axs_slice_parse_chained(axs_slice *sl) {
    const uint8_t *d = sl->data;
    size_t base = sl->chained_off;
    if (base + 28 > sl->len) return -1;
    uint32_t starts_off = axs_rd32le(d + base + 4);
    uint32_t imports_off = axs_rd32le(d + base + 8);
    uint32_t symbols_off = axs_rd32le(d + base + 12);
    uint32_t imports_count = axs_rd32le(d + base + 16);
    uint32_t imports_format = axs_rd32le(d + base + 20);
    sl->imports_format = imports_format;

    /* 1=IMPORT(4B) 2=IMPORT_ADDEND(8B) 3=IMPORT_ADDEND64(16B) */
    size_t entry_size = imports_format == 3 ? 16u : (imports_format == 2 ? 8u : 4u);
    for (uint32_t i = 0; i < imports_count; i++) {
        size_t eo = base + imports_off + (size_t)i * entry_size;
        if (eo + entry_size > sl->len) break;
        uint32_t ordinal = 0;
        int weak = 0;
        uint32_t name_off = 0;
        int64_t addend = 0;
        if (imports_format == 3) {
            uint64_t raw = axs_rd64le(d + eo);
            ordinal = (uint32_t)(raw & 0xFFFFu);
            weak = (int)((raw >> 16) & 1u);
            name_off = (uint32_t)(raw >> 32);
            addend = (int64_t)axs_rd64le(d + eo + 8);
        } else {
            uint32_t raw = axs_rd32le(d + eo);
            ordinal = raw & 0xFFu;
            weak = (int)((raw >> 8) & 1u);
            name_off = raw >> 9;
            if (imports_format == 2) addend = (int64_t)(int32_t)axs_rd32le(d + eo + 4);
        }
        size_t no = base + symbols_off + name_off;
        if (no >= sl->len) continue;
        size_t end = no;
        while (end < sl->len && d[end]) end++;
        char *name = malloc(end - no + 1);
        if (!name) continue;
        memcpy(name, d + no, end - no);
        name[end - no] = '\0';

        if (axs_grow((void **)&sl->imports, &sl->capimports, sl->nimports + 1,
                     sizeof(axs_import)) != 0) {
            free(name);
            continue;
        }
        axs_import *imp = &sl->imports[sl->nimports++];
        memset(imp, 0, sizeof(*imp));
        imp->name = name;
        imp->ordinal = ordinal;
        imp->weak = weak;
        imp->addend = (int32_t)addend;
        imp->index = (int)i;
        imp->entry_off = eo;
    }

    size_t starts = base + starts_off;
    if (starts + 4 > sl->len) return 0;
    uint32_t seg_count = axs_rd32le(d + starts);
    for (uint32_t si = 0; si < seg_count; si++) {
        size_t eo = starts + 4 + (size_t)si * 4u;
        if (eo + 4 > sl->len) break;
        uint32_t seg_info_off = axs_rd32le(d + eo);
        if (seg_info_off == 0) continue;
        size_t p = starts + seg_info_off;
        if (p + 22 > sl->len) continue;
        /* dyld_chained_starts_in_segment:
         * size(4) page_size(2) pointer_format(2) segment_offset(8)
         * max_valid_pointer(4) page_count(2) page_start[] */
        uint16_t page_size_raw = (uint16_t)(d[p + 4] | (d[p + 5] << 8));
        uint16_t ptr_format = (uint16_t)(d[p + 6] | (d[p + 7] << 8));
        uint64_t seg_offset = axs_rd64le(d + p + 8);
        uint16_t page_count = (uint16_t)(d[p + 20] | (d[p + 21] << 8));
        if (sl->ptr_format == 0) sl->ptr_format = ptr_format;
        uint32_t page_size = page_size_raw ? page_size_raw : 0x1000u;
        uint64_t seg_base = axs_slice_base_va(sl) + seg_offset;

        for (uint16_t pi = 0; pi < page_count; pi++) {
            size_t q = p + 22 + (size_t)pi * 2u;
            if (q + 2 > sl->len) break;
            uint16_t ps = (uint16_t)(d[q] | (d[q + 1] << 8));
            if (ps == 0xFFFF) continue;
            uint64_t ptr_va = seg_base + (uint64_t)pi * page_size + ps;

            /* 沿指针链走一遍，记录绑定槽 */
            for (int guard = 0; guard < 100000; guard++) {
                size_t off = 0;
                if (axs_slice_va2off(sl, ptr_va, &off) != 0) break;
                if (off + 8 > sl->len) break;
                uint64_t v = axs_rd64le(d + off);
                uint32_t nxt = 0;
                uint32_t stride = 4;
                int is_bind = 0;
                uint32_t ordinal = 0;
                if (ptr_format == AXS_CHAINED_PTR_64 || ptr_format == AXS_CHAINED_PTR_64_OFFSET) {
                    is_bind = (int)((v >> 63) & 1u);
                    nxt = (uint32_t)((v >> 51) & 0xFFFu);
                    stride = 4;
                    if (is_bind) ordinal = (uint32_t)(v & 0xFFFFFFu);
                } else if (ptr_format == AXS_CHAINED_PTR_ARM64E ||
                           ptr_format == AXS_CHAINED_PTR_ARM64E_USERLAND ||
                           ptr_format == AXS_CHAINED_PTR_ARM64E_USERLAND24) {
                    is_bind = (int)((v >> 62) & 1u);
                    nxt = (uint32_t)((v >> 51) & 0x7FFu);
                    stride = 8;
                    if (is_bind) {
                        if (ptr_format == AXS_CHAINED_PTR_ARM64E_USERLAND24)
                            ordinal = (uint32_t)(v & 0xFFFFFFu);
                        else
                            ordinal = (uint32_t)(v & 0xFFFFu);
                    }
                } else {
                    break;
                }
                if (is_bind && ordinal) {
                    if (axs_grow((void **)&sl->binds, &sl->capbinds, sl->nbinds + 1,
                                 sizeof(axs_bind_slot)) == 0) {
                        sl->binds[sl->nbinds].off = off;
                        sl->binds[sl->nbinds].idx = ordinal - 1;
                        sl->nbinds++;
                    }
                }
                if (nxt == 0) break;
                ptr_va += (uint64_t)nxt * stride;
            }
        }
    }
    return 0;
}

int axs_slice_chained_target(const axs_slice *sl, size_t entry_off, size_t *out_off) {
    if (!sl->has_chained || entry_off + 8 > sl->len) return -1;
    uint64_t v = axs_rd64le(sl->data + entry_off);
    uint16_t fmt = sl->ptr_format;
    uint64_t target = 0;
    if (fmt == AXS_CHAINED_PTR_64 || fmt == AXS_CHAINED_PTR_64_OFFSET) {
        if ((v >> 63) & 1u) return -1;
        target = v & 0xFFFFFFFFFULL;
        if (fmt == AXS_CHAINED_PTR_64) return axs_slice_va2off(sl, target, out_off);
    } else if (fmt == AXS_CHAINED_PTR_ARM64E || fmt == AXS_CHAINED_PTR_ARM64E_USERLAND ||
               fmt == AXS_CHAINED_PTR_ARM64E_USERLAND24) {
        if ((v >> 62) & 1u) return -1;
        int auth = (int)((v >> 63) & 1u);
        target = auth ? (v & 0xFFFFFFFFULL) : (v & 0x7FFFFFFFFFFULL);
    } else {
        return -1;
    }
    return axs_slice_va2off(sl, axs_slice_base_va(sl) + target, out_off);
}

int axs_slice_set_chained_target(axs_slice *sl, size_t entry_off, size_t new_off) {
    if (!sl->has_chained || entry_off + 8 > sl->len) return -1;
    uint64_t v = axs_rd64le(sl->data + entry_off);
    uint16_t fmt = sl->ptr_format;
    uint64_t new_va = 0;
    if (axs_slice_off2va(sl, new_off, &new_va) != 0) return -1;
    uint64_t vmoff = new_va - axs_slice_base_va(sl);

    if (fmt == AXS_CHAINED_PTR_64) {
        v = (v & ~0xFFFFFFFFFULL) | (new_va & 0xFFFFFFFFFULL);
    } else if (fmt == AXS_CHAINED_PTR_64_OFFSET) {
        v = (v & ~0xFFFFFFFFFULL) | (vmoff & 0xFFFFFFFFFULL);
    } else {
        if ((v >> 63) & 1u) {
            v = (v & ~0xFFFFFFFFULL) | (vmoff & 0xFFFFFFFFULL);
        } else {
            v = (v & ~0x7FFFFFFFFFFULL) | (vmoff & 0x7FFFFFFFFFFULL);
        }
    }
    axs_wr64le(sl->data + entry_off, v);
    return 0;
}

/* ---------- stub 表 ---------- */

int axs_slice_collect_stubs(const axs_slice *sl, axs_stub **out, size_t *count) {
    *out = NULL;
    *count = 0;
    axs_stub *items = NULL;
    size_t n = 0, cap = 0;

    for (size_t i = 0; i < sl->nsects; i++) {
        const axs_section *sec = &sl->sects[i];
        int is_plain = strcmp(sec->name, "__stubs") == 0;
        int is_other = strcmp(sec->name, "__auth_stubs") == 0 ||
                       strcmp(sec->name, "__stub_helper") == 0;
        if (!is_plain && !is_other) continue;
        size_t step = is_plain ? 12 : 16;
        size_t nstubs = (size_t)(sec->size / step);
        for (size_t k = 0; k < nstubs; k++) {
            uint64_t va = sec->addr + (uint64_t)k * step;
            size_t off = 0;
            if (axs_slice_va2off(sl, va, &off) != 0) continue;
            if (off + 4 > sl->len) continue;
            uint32_t ins0 = axs_rd32le(sl->data + off);
            if (!axs_arm64_is_adrp(ins0)) continue;
            uint64_t page = 0;
            axs_arm64_adrp_dec(ins0, va, &page);
            int has_target = 0;
            uint64_t target = 0;
            if (off + 8 <= sl->len) {
                uint32_t ins1 = axs_rd32le(sl->data + off + 4);
                if ((ins1 & 0xFF000000u) == 0x91000000u) {
                    uint32_t shift = (ins1 >> 22) & 3u;
                    target = page + (((ins1 >> 10) & 0xFFFu) << (12 * shift));
                    has_target = 1;
                } else if ((ins1 & 0xFFC00000u) == 0xF9400000u) {
                    target = page + ((ins1 >> 10) & 0xFFFu) * 8u;
                    has_target = 1;
                }
            }
            if (!has_target) {
                for (int k2 = 1; k2 <= 2; k2++) {
                    size_t io = off + (size_t)k2 * 4;
                    if (io + 4 > sl->len) break;
                    uint32_t ins = axs_rd32le(sl->data + io);
                    if ((ins & 0xFFC00000u) == 0xF9400000u) {
                        target = page + ((ins >> 10) & 0xFFFu) * 8u;
                        has_target = 1;
                        break;
                    }
                    if ((ins & 0xFF000000u) == 0x91000000u) {
                        target = page + ((ins >> 10) & 0xFFFu);
                        has_target = 1;
                        break;
                    }
                }
            }
            if (!has_target) continue;
            if (axs_grow((void **)&items, &cap, n + 1, sizeof(axs_stub)) != 0) continue;
            items[n].stub_va = va;
            items[n].target_va = target;
            n++;
        }
    }
    *out = items;
    *count = n;
    return 0;
}

/* ---------- 代码签名结构 ---------- */

int axs_slice_codesign(const axs_slice *sl, axs_codesign *cs) {
    memset(cs, 0, sizeof(*cs));
    if (!sl->has_sig) return -1;
    size_t base = sl->sig_off;
    if (base + 12 > sl->len) return -1;
    uint32_t magic = axs_rd32be(sl->data + base);
    uint32_t length = axs_rd32be(sl->data + base + 4);
    uint32_t count = axs_rd32be(sl->data + base + 8);
    if (magic != AXS_CSMAGIC_EMBEDDED_SIGNATURE) return -1;

    cs->base = base;
    cs->len = length;
    if (count > 64) count = 64;
    cs->entries = calloc(count ? count : 1, sizeof(axs_cs_entry));
    if (!cs->entries) return -1;
    for (uint32_t k = 0; k < count; k++) {
        size_t eo = base + 12 + (size_t)k * 8u;
        if (eo + 8 > sl->len) break;
        uint32_t type = axs_rd32be(sl->data + eo);
        uint32_t off = axs_rd32be(sl->data + eo + 4);
        size_t blob = base + off;
        if (blob + 8 > sl->len) continue;
        axs_cs_entry *ent = &cs->entries[cs->nentries++];
        ent->type = type;
        ent->off = blob;
        ent->magic = axs_rd32be(sl->data + blob);
        ent->len = axs_rd32be(sl->data + blob + 4);
    }
    return 0;
}

void axs_codesign_free(axs_codesign *cs) {
    if (!cs) return;
    free(cs->entries);
    cs->entries = NULL;
    cs->nentries = 0;
}

/* ---------- 切片解析 ---------- */

static int axs_slice_parse_segment(axs_slice *sl, size_t off, uint32_t cmdsize) {
    const uint8_t *d = sl->data;
    if (cmdsize < 72) return -1;
    if (axs_grow((void **)&sl->segs, &sl->capsegs, sl->nsegs + 1, sizeof(axs_segment)) != 0)
        return -1;
    axs_segment *seg = &sl->segs[sl->nsegs++];
    memset(seg, 0, sizeof(*seg));
    axs_copy_name(seg->name, d + off + 8);
    seg->vmaddr = axs_rd64le(d + off + 24);
    seg->vmsize = axs_rd64le(d + off + 32);
    seg->fileoff = axs_rd64le(d + off + 40);
    seg->filesize = axs_rd64le(d + off + 48);
    seg->maxprot = axs_rd32le(d + off + 56);
    seg->initprot = axs_rd32le(d + off + 60);
    uint32_t nsects = axs_rd32le(d + off + 64);
    size_t p = off + 72;
    for (uint32_t i = 0; i < nsects; i++) {
        if (p + 80 > off + cmdsize) break;
        if (axs_grow((void **)&sl->sects, &sl->capsects, sl->nsects + 1,
                     sizeof(axs_section)) != 0) break;
        axs_section *sect = &sl->sects[sl->nsects++];
        memset(sect, 0, sizeof(*sect));
        axs_copy_name(sect->name, d + p);
        axs_copy_name(sect->segname, d + p + 16);
        sect->addr = axs_rd64le(d + p + 32);
        sect->size = axs_rd64le(d + p + 40);
        sect->offset = axs_rd32le(d + p + 48);
        sect->align = axs_rd32le(d + p + 52);
        sect->reloff = axs_rd32le(d + p + 56);
        sect->nreloc = axs_rd32le(d + p + 60);
        sect->flags = axs_rd32le(d + p + 64);
        p += 80;
    }
    return 0;
}

static int axs_slice_parse_dylib(axs_slice *sl, size_t off, uint32_t cmdsize, uint32_t cmd) {
    const uint8_t *d = sl->data;
    if (cmdsize < 24) return -1;
    uint32_t name_off = axs_rd32le(d + off + 8);
    if (name_off >= cmdsize) return -1;
    size_t start = off + name_off;
    size_t limit = off + cmdsize;
    size_t end = start;
    while (end < limit && d[end]) end++;
    char *name = malloc(end - start + 1);
    if (!name) return -1;
    memcpy(name, d + start, end - start);
    name[end - start] = '\0';
    if (axs_grow((void **)&sl->dylibs, &sl->capdylibs, sl->ndylibs + 1, sizeof(axs_dylib)) != 0) {
        free(name);
        return -1;
    }
    axs_dylib *lib = &sl->dylibs[sl->ndylibs++];
    lib->name = name;
    lib->cmd = cmd;
    lib->lc_off = off;
    return 0;
}

/* LC_RPATH 结构与 dylib 一样：path_offset(4) 之后就是路径字符串 */
static int axs_slice_parse_rpath(axs_slice *sl, size_t off, uint32_t cmdsize) {
    const uint8_t *d = sl->data;
    if (cmdsize < 12) return -1;
    uint32_t name_off = axs_rd32le(d + off + 8);
    if (name_off >= cmdsize) return -1;
    size_t start = off + name_off;
    size_t limit = off + cmdsize;
    size_t end = start;
    while (end < limit && d[end]) end++;
    char *name = malloc(end - start + 1);
    if (!name) return -1;
    memcpy(name, d + start, end - start);
    name[end - start] = '\0';
    if (axs_grow((void **)&sl->rpaths, &sl->caprpaths, sl->nrpaths + 1, sizeof(axs_dylib)) != 0) {
        free(name);
        return -1;
    }
    axs_dylib *item = &sl->rpaths[sl->nrpaths++];
    item->name = name;
    item->cmd = AXS_LC_RPATH;
    item->lc_off = off;
    return 0;
}

static int axs_slice_parse(axs_slice *sl) {
    if (sl->len < 32) return -1;
    if (axs_rd32le(sl->data) != AXS_MH_MAGIC_64) return -1;
    sl->cputype = axs_rd32le(sl->data + 4);
    sl->cpusubtype = axs_rd32le(sl->data + 8);
    uint32_t ncmds = axs_rd32le(sl->data + 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > sl->len) return -1;
        uint32_t cmd = axs_rd32le(sl->data + off);
        uint32_t cmdsize = axs_rd32le(sl->data + off + 4);
        if (cmdsize < 8 || off + cmdsize > sl->len) return -1;
        uint32_t base = cmd & 0x7FFFFFFFu;
        if (base == AXS_LC_SEGMENT_64) {
            axs_slice_parse_segment(sl, off, cmdsize);
        } else if (base == AXS_LC_LOAD_DYLIB || base == 0xDu || base == 0x18u ||
                   base == 0x1Fu || base == 0x23u) {
            axs_slice_parse_dylib(sl, off, cmdsize, cmd);
        } else if (base == AXS_LC_RPATH) {
            axs_slice_parse_rpath(sl, off, cmdsize);
        } else if (base == AXS_LC_CODE_SIGNATURE) {
            sl->sig_off = axs_rd32le(sl->data + off + 8);
            sl->sig_size = axs_rd32le(sl->data + off + 12);
            sl->has_sig = 1;
        } else if (base == 0x34u) {
            sl->chained_off = axs_rd32le(sl->data + off + 8);
            sl->chained_size = axs_rd32le(sl->data + off + 12);
            sl->has_chained = 1;
        }
        off += cmdsize;
    }
    if (sl->has_chained) axs_slice_parse_chained(sl);
    return 0;
}

int axs_fat_parse(axs_fat *fat, uint8_t *data, size_t len) {
    memset(fat, 0, sizeof(*fat));
    fat->data = data;
    fat->len = len;
    if (len < 8) return -1;

    uint32_t be = axs_rd32be(data);
    if (be == AXS_FAT_MAGIC || be == AXS_FAT_MAGIC_64) {
        fat->is_fat = 1;
        uint32_t n = axs_rd32be(data + 4);
        if (n == 0 || n > 32) return -1;
        int wide = (be == AXS_FAT_MAGIC_64);
        size_t ent = wide ? 32 : 20;
        if (8 + (size_t)n * ent > len) return -1;
        fat->slices = calloc(n, sizeof(axs_slice));
        if (!fat->slices) return -1;
        for (uint32_t i = 0; i < n; i++) {
            size_t p = 8 + (size_t)i * ent;
            uint32_t cpu = axs_rd32be(data + p);
            uint32_t sub = axs_rd32be(data + p + 4);
            uint64_t off, size;
            if (wide) {
                off = axs_rd64be(data + p + 8);
                size = axs_rd64be(data + p + 16);
            } else {
                off = axs_rd32be(data + p + 8);
                size = axs_rd32be(data + p + 12);
            }
            if (off > len || size > len - off) return -1;
            axs_slice *sl = &fat->slices[fat->nslices++];
            memset(sl, 0, sizeof(*sl));
            sl->data = data + off;
            sl->len = (size_t)size;
            sl->cputype = cpu;
            sl->cpusubtype = sub;
            if (axs_slice_parse(sl) != 0) return -1;
        }
        return 0;
    }

    if (axs_rd32le(data) != AXS_MH_MAGIC_64) return -1;
    fat->slices = calloc(1, sizeof(axs_slice));
    if (!fat->slices) return -1;
    axs_slice *sl = &fat->slices[fat->nslices++];
    memset(sl, 0, sizeof(*sl));
    sl->data = data;
    sl->len = len;
    sl->cputype = axs_rd32le(data + 4);
    sl->cpusubtype = axs_rd32le(data + 8);
    if (axs_slice_parse(sl) != 0) return -1;
    return 0;
}

void axs_fat_free(axs_fat *fat) {
    if (!fat) return;
    for (size_t i = 0; i < fat->nslices; i++) {
        axs_slice *sl = &fat->slices[i];
        for (size_t k = 0; k < sl->ndylibs; k++) free(sl->dylibs[k].name);
        for (size_t k = 0; k < sl->nrpaths; k++) free(sl->rpaths[k].name);
        for (size_t k = 0; k < sl->nimports; k++) free(sl->imports[k].name);
        free(sl->segs);
        free(sl->sects);
        free(sl->dylibs);
        free(sl->rpaths);
        free(sl->imports);
        free(sl->binds);
    }
    free(fat->slices);
    memset(fat, 0, sizeof(*fat));
}
