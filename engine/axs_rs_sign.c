#include "axs_rs_sign.h"
#include "axs_rs_digest.h"

#include <stdlib.h>
#include <string.h>

#define AXS_CD_MAGIC 0xFADE0C02u

typedef struct {
    size_t blob;        /* CodeDirectory 在切片内的偏移 */
    uint32_t hash_off;
    uint32_t hash_size;
    uint32_t hash_type;
    uint32_t n_code;
    uint32_t code_limit;
    uint32_t page_size;
    uint32_t ident_off;
} axs_codedir;

static uint32_t axs_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static const char *axs_hash_name(uint32_t type, char *scratch, size_t scratch_len) {
    switch (type) {
        case 1: return "SHA-1";
        case 2: return "SHA-256";
        case 3: return "SHA-384";
        default:
            snprintf(scratch, scratch_len, "%u", type);
            return scratch;
    }
}

static int axs_hash_pages(const axs_slice *sl, const axs_codedir *cd,
                          uint8_t *digest, int write_back) {
    const uint8_t *data = sl->data;
    size_t digest_len = 0;
    switch (cd->hash_type) {
        case 1: digest_len = AXS_SHA1_DIGEST_LEN; break;
        case 2: digest_len = AXS_SHA256_DIGEST_LEN; break;
        case 3: digest_len = AXS_SHA384_DIGEST_LEN; break;
        default: return -1;
    }
    if (cd->hash_size > digest_len) return -1;
    if (cd->page_size == 0) return -1;

    size_t table = cd->blob + cd->hash_off;
    if (table + (size_t)cd->n_code * cd->hash_size > sl->len) return -1;

    uint8_t full[AXS_SHA384_DIGEST_LEN];
    for (uint32_t i = 0; i < cd->n_code; i++) {
        size_t start = (size_t)i * cd->page_size;
        if (start >= cd->code_limit) break;
        size_t end = start + cd->page_size;
        if (end > cd->code_limit) end = cd->code_limit;
        if (end > sl->len) end = sl->len;
        if (start >= end) break;

        if (cd->hash_type == 1) axs_sha1(data + start, end - start, full);
        else if (cd->hash_type == 2) axs_sha256(data + start, end - start, full);
        else axs_sha384(data + start, end - start, full);

        size_t dst = table + (size_t)i * cd->hash_size;
        if (write_back) {
            memcpy((uint8_t *)sl->data + dst, full, cd->hash_size);
        } else if (digest) {
            if (memcmp(sl->data + dst, full, cd->hash_size) != 0) digest[i] = 1;
        }
    }
    return (int)cd->n_code;
}

static size_t axs_collect_codedirs(const axs_slice *sl, axs_codedir *out, size_t max) {
    axs_codesign cs;
    if (axs_slice_codesign(sl, &cs) != 0) return 0;
    size_t n = 0;
    for (size_t i = 0; i < cs.nentries && n < max; i++) {
        const axs_cs_entry *ent = &cs.entries[i];
        if (ent->magic != AXS_CD_MAGIC) continue;
        if (ent->off + 40 > sl->len) continue;
        const uint8_t *p = sl->data + ent->off;
        axs_codedir *cd = &out[n++];
        memset(cd, 0, sizeof(*cd));
        cd->blob = ent->off;
        cd->hash_off = axs_be32(p + 16);
        cd->ident_off = axs_be32(p + 20);
        cd->n_code = axs_be32(p + 28);
        cd->code_limit = axs_be32(p + 32);
        cd->hash_size = p[36];
        cd->hash_type = p[37];
        uint32_t page_exp = p[39];
        if (page_exp > 24) page_exp = 12;
        cd->page_size = 1u << page_exp;
    }
    axs_codesign_free(&cs);
    return n;
}

int axs_sign_resign(axs_slice *sl, axs_report *rep, const char *rel) {
    axs_codedir dirs[8];
    size_t n = axs_collect_codedirs(sl, dirs, 8);
    if (n == 0) return 0;

    for (size_t i = 0; i < n; i++) {
        if (axs_hash_pages(sl, &dirs[i], NULL, 1) < 0) {
            char scratch[16];
            axs_report_error(rep, rel, "%s 重签失败：不支持的 hashType=%s",
                             axs_slice_arch_name(sl),
                             axs_hash_name(dirs[i].hash_type, scratch, sizeof(scratch)));
            return -1;
        }
    }

    axs_buf summary;
    axs_buf_init(&summary);
    axs_sign_summary(sl, &summary);
    axs_report_info(rep, rel, "%s 页哈希重算：%s", axs_slice_arch_name(sl),
                    summary.data ? summary.data : "");
    axs_buf_free(&summary);
    return 0;
}

int axs_sign_verify(const axs_slice *sl, long *mismatch, long *unknown) {
    axs_codedir dirs[8];
    size_t n = axs_collect_codedirs(sl, dirs, 8);
    for (size_t i = 0; i < n; i++) {
        uint8_t *flags = calloc(dirs[i].n_code ? dirs[i].n_code : 1, 1);
        if (!flags) continue;
        int rc = axs_hash_pages(sl, &dirs[i], flags, 0);
        if (rc < 0) {
            if (unknown) (*unknown)++;
            free(flags);
            continue;
        }
        for (uint32_t k = 0; k < dirs[i].n_code; k++) {
            if (flags[k] && mismatch) (*mismatch)++;
        }
        free(flags);
    }
    return 0;
}

void axs_sign_summary(const axs_slice *sl, axs_buf *out) {
    axs_codedir dirs[8];
    size_t n = axs_collect_codedirs(sl, dirs, 8);
    if (n == 0) {
        axs_buf_puts(out, "无签名");
        return;
    }
    int first = 1;
    for (size_t i = 0; i < n; i++) {
        char scratch[16];
        if (!first) axs_buf_puts(out, " + ");
        axs_buf_printf(out, "%s/%u页", axs_hash_name(dirs[i].hash_type, scratch, sizeof(scratch)),
                       dirs[i].n_code);
        first = 0;
    }
}
