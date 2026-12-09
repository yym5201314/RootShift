/* 轻量摘要实现：SHA-1 / SHA-256 / SHA-384（CodeDirectory 只用到这三种） */
#ifndef AXS_RS_DIGEST_H
#define AXS_RS_DIGEST_H

#include <stdint.h>
#include <stddef.h>

#define AXS_SHA1_DIGEST_LEN 20
#define AXS_SHA256_DIGEST_LEN 32
#define AXS_SHA384_DIGEST_LEN 48

void axs_sha1(const uint8_t *data, size_t len, uint8_t out[AXS_SHA1_DIGEST_LEN]);
void axs_sha256(const uint8_t *data, size_t len, uint8_t out[AXS_SHA256_DIGEST_LEN]);
void axs_sha384(const uint8_t *data, size_t len, uint8_t out[AXS_SHA384_DIGEST_LEN]);

#endif
