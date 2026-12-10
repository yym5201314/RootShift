/* Mach-O 解析：fat/thin、load commands、sections、chained fixups、导入表、stub 表 */
#ifndef AXS_RS_MACHO_H
#define AXS_RS_MACHO_H

#include <stdint.h>
#include <stddef.h>

#define AXS_MH_MAGIC_64 0xFEEDFACFu
#define AXS_FAT_MAGIC 0xCAFEBABEu
#define AXS_FAT_MAGIC_64 0xCAFEBABFu

#define AXS_LC_SEGMENT_64 0x19u
#define AXS_LC_LOAD_DYLIB 0xCu
#define AXS_LC_LOAD_WEAK_DYLIB 0x80000018u
#define AXS_LC_RPATH 0x1Cu
#define AXS_LC_CODE_SIGNATURE 0x1Du
#define AXS_LC_DYLD_CHAINED_FIXUPS 0x80000034u

#define AXS_CSMAGIC_CODEDIRECTORY 0xFADE0C02u
#define AXS_CSMAGIC_EMBEDDED_SIGNATURE 0xFADE0CC0u

#define AXS_CHAINED_PTR_ARM64E 1
#define AXS_CHAINED_PTR_64 2
#define AXS_CHAINED_PTR_64_OFFSET 6
#define AXS_CHAINED_PTR_ARM64E_USERLAND 9
#define AXS_CHAINED_PTR_ARM64E_USERLAND24 12

typedef struct {
    char name[17];
    char segname[17];
    uint64_t addr;
    uint64_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
} axs_section;

typedef struct {
    char name[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
} axs_segment;

typedef struct {
    char *name;
    uint32_t cmd;
    size_t lc_off;
} axs_dylib;

typedef struct {
    char *name;
    uint32_t ordinal;
    int weak;
    int32_t addend;
    int index;
    size_t entry_off;   /* chained imports 表里该项的偏移，用于改弱引用位 */
} axs_import;

typedef struct {
    size_t off;   /* 绑定槽在切片内的偏移 */
    uint32_t idx; /* 导入符号下标 */
} axs_bind_slot;

typedef struct {
    uint8_t *data;   /* 指向文件缓冲，原地改写 */
    size_t len;
    uint32_t cputype;
    uint32_t cpusubtype;

    axs_segment *segs;
    size_t nsegs, capsegs;
    axs_section *sects;
    size_t nsects, capsects;
    axs_dylib *dylibs;
    size_t ndylibs, capdylibs;
    /* LC_RPATH：dlopen("@rpath/...") 的搜索目录，隐根里同样带 .jbroot 前缀 */
    axs_dylib *rpaths;
    size_t nrpaths, caprpaths;
    axs_import *imports;
    size_t nimports, capimports;
    axs_bind_slot *binds;
    size_t nbinds, capbinds;

    int has_sig;
    uint32_t sig_off, sig_size;
    int has_chained;
    uint32_t chained_off, chained_size;
    uint32_t imports_format;
    uint16_t ptr_format;
} axs_slice;

typedef struct {
    uint8_t *data;
    size_t len;
    int is_fat;
    axs_slice *slices;
    size_t nslices;
} axs_fat;

typedef struct {
    uint64_t stub_va;
    uint64_t target_va;
} axs_stub;

typedef struct {
    uint32_t type;
    size_t off;
    uint32_t magic;
    uint32_t len;
} axs_cs_entry;

typedef struct {
    size_t base;
    uint32_t len;
    axs_cs_entry *entries;
    size_t nentries;
} axs_codesign;

int axs_fat_parse(axs_fat *fat, uint8_t *data, size_t len);
void axs_fat_free(axs_fat *fat);

int axs_slice_va2off(const axs_slice *sl, uint64_t va, size_t *out);
int axs_slice_off2va(const axs_slice *sl, size_t off, uint64_t *out);
const axs_section *axs_slice_section(const axs_slice *sl, const char *seg, const char *sect);
int axs_slice_is_arm64e(const axs_slice *sl);
const char *axs_slice_arch_name(const axs_slice *sl);
uint64_t axs_slice_base_va(const axs_slice *sl);

int axs_slice_chained_target(const axs_slice *sl, size_t entry_off, size_t *out_off);
int axs_slice_set_chained_target(axs_slice *sl, size_t entry_off, size_t new_off);

int axs_slice_collect_stubs(const axs_slice *sl, axs_stub **out, size_t *count);
int axs_slice_codesign(const axs_slice *sl, axs_codesign *cs);
void axs_codesign_free(axs_codesign *cs);

#endif
