#include "axs_rs_digest.h"

#include <string.h>

/* ============================== SHA-1 ============================== */

typedef struct {
    uint32_t h[5];
    uint64_t total;
    uint8_t buf[64];
    size_t buflen;
} axs_sha1_ctx;

static uint32_t axs_rotl32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

static void axs_sha1_block(axs_sha1_ctx *ctx, const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = axs_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3], e = ctx->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t tmp = axs_rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = axs_rotl32(b, 30);
        b = a;
        a = tmp;
    }
    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
}

static void axs_sha1_init(axs_sha1_ctx *ctx) {
    ctx->h[0] = 0x67452301;
    ctx->h[1] = 0xEFCDAB89;
    ctx->h[2] = 0x98BADCFE;
    ctx->h[3] = 0x10325476;
    ctx->h[4] = 0xC3D2E1F0;
    ctx->total = 0;
    ctx->buflen = 0;
}

static void axs_sha1_update(axs_sha1_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total += (uint64_t)len;
    if (ctx->buflen) {
        size_t need = 64 - ctx->buflen;
        if (len < need) {
            memcpy(ctx->buf + ctx->buflen, data, len);
            ctx->buflen += len;
            return;
        }
        memcpy(ctx->buf + ctx->buflen, data, need);
        axs_sha1_block(ctx, ctx->buf);
        ctx->buflen = 0;
        data += need;
        len -= need;
    }
    while (len >= 64) {
        axs_sha1_block(ctx, data);
        data += 64;
        len -= 64;
    }
    if (len) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

static void axs_sha1_final(axs_sha1_ctx *ctx) {
    uint64_t bits = ctx->total * 8;
    uint8_t pad[128];
    size_t padlen;
    pad[0] = 0x80;
    size_t rem = (size_t)(ctx->total % 64);
    padlen = (rem < 56) ? (56 - rem) : (120 - rem);
    memset(pad + 1, 0, padlen - 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (56 - i * 8));
    axs_sha1_update(ctx, pad, padlen);
    axs_sha1_update(ctx, lenbuf, 8);
}

void axs_sha1(const uint8_t *data, size_t len, uint8_t out[AXS_SHA1_DIGEST_LEN]) {
    axs_sha1_ctx ctx;
    axs_sha1_init(&ctx);
    axs_sha1_update(&ctx, data, len);
    axs_sha1_final(&ctx);
    for (int i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(ctx.h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx.h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx.h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx.h[i]);
    }
}

/* ============================= SHA-256 ============================= */

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t buflen;
} axs_sha256_ctx;

static const uint32_t axs_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t axs_rotr32(uint32_t v, int n) {
    return (v >> n) | (v << (32 - n));
}

static void axs_sha256_block(axs_sha256_ctx *ctx, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = axs_rotr32(w[i - 15], 7) ^ axs_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = axs_rotr32(w[i - 2], 17) ^ axs_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = axs_rotr32(e, 6) ^ axs_rotr32(e, 11) ^ axs_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + axs_sha256_k[i] + w[i];
        uint32_t s0 = axs_rotr32(a, 2) ^ axs_rotr32(a, 13) ^ axs_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
    ctx->h[5] += f;
    ctx->h[6] += g;
    ctx->h[7] += h;
}

static void axs_sha256_init(axs_sha256_ctx *ctx) {
    static const uint32_t iv[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    memcpy(ctx->h, iv, sizeof(iv));
    ctx->total = 0;
    ctx->buflen = 0;
}

static void axs_sha256_update(axs_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total += (uint64_t)len;
    if (ctx->buflen) {
        size_t need = 64 - ctx->buflen;
        if (len < need) {
            memcpy(ctx->buf + ctx->buflen, data, len);
            ctx->buflen += len;
            return;
        }
        memcpy(ctx->buf + ctx->buflen, data, need);
        axs_sha256_block(ctx, ctx->buf);
        ctx->buflen = 0;
        data += need;
        len -= need;
    }
    while (len >= 64) {
        axs_sha256_block(ctx, data);
        data += 64;
        len -= 64;
    }
    if (len) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

static void axs_sha256_final(axs_sha256_ctx *ctx) {
    uint64_t bits = ctx->total * 8;
    uint8_t pad[128];
    pad[0] = 0x80;
    size_t rem = (size_t)(ctx->total % 64);
    size_t padlen = (rem < 56) ? (56 - rem) : (120 - rem);
    memset(pad + 1, 0, padlen - 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (56 - i * 8));
    axs_sha256_update(ctx, pad, padlen);
    axs_sha256_update(ctx, lenbuf, 8);
}

void axs_sha256(const uint8_t *data, size_t len, uint8_t out[AXS_SHA256_DIGEST_LEN]) {
    axs_sha256_ctx ctx;
    axs_sha256_init(&ctx);
    axs_sha256_update(&ctx, data, len);
    axs_sha256_final(&ctx);
    for (int i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(ctx.h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx.h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx.h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx.h[i]);
    }
}

/* ============================= SHA-384 ============================= */

typedef struct {
    uint64_t h[8];
    uint64_t total;
    uint8_t buf[128];
    size_t buflen;
} axs_sha512_ctx;

static const uint64_t axs_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static uint64_t axs_rotr64(uint64_t v, int n) {
    return (v >> n) | (v << (64 - n));
}

static void axs_sha512_block(axs_sha512_ctx *ctx, const uint8_t *p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = 0;
        for (int k = 0; k < 8; k++) w[i] = (w[i] << 8) | p[i * 8 + k];
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = axs_rotr64(w[i - 15], 1) ^ axs_rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = axs_rotr64(w[i - 2], 19) ^ axs_rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint64_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t s1 = axs_rotr64(e, 14) ^ axs_rotr64(e, 18) ^ axs_rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t temp1 = h + s1 + ch + axs_sha512_k[i] + w[i];
        uint64_t s0 = axs_rotr64(a, 28) ^ axs_rotr64(a, 34) ^ axs_rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
    ctx->h[5] += f;
    ctx->h[6] += g;
    ctx->h[7] += h;
}

static void axs_sha384_init(axs_sha512_ctx *ctx) {
    static const uint64_t iv[8] = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
    };
    memcpy(ctx->h, iv, sizeof(iv));
    ctx->total = 0;
    ctx->buflen = 0;
}

static void axs_sha512_update(axs_sha512_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total += (uint64_t)len;
    if (ctx->buflen) {
        size_t need = 128 - ctx->buflen;
        if (len < need) {
            memcpy(ctx->buf + ctx->buflen, data, len);
            ctx->buflen += len;
            return;
        }
        memcpy(ctx->buf + ctx->buflen, data, need);
        axs_sha512_block(ctx, ctx->buf);
        ctx->buflen = 0;
        data += need;
        len -= need;
    }
    while (len >= 128) {
        axs_sha512_block(ctx, data);
        data += 128;
        len -= 128;
    }
    if (len) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

static void axs_sha384_final(axs_sha512_ctx *ctx) {
    uint64_t bits = ctx->total * 8;
    uint8_t pad[256];
    pad[0] = 0x80;
    size_t rem = (size_t)(ctx->total % 128);
    size_t padlen = (rem < 112) ? (112 - rem) : (240 - rem);
    memset(pad + 1, 0, padlen - 1);
    uint8_t lenbuf[16];
    memset(lenbuf, 0, 8);
    for (int i = 0; i < 8; i++) lenbuf[8 + i] = (uint8_t)(bits >> (56 - i * 8));
    axs_sha512_update(ctx, pad, padlen);
    axs_sha512_update(ctx, lenbuf, 16);
}

void axs_sha384(const uint8_t *data, size_t len, uint8_t out[AXS_SHA384_DIGEST_LEN]) {
    axs_sha512_ctx ctx;
    axs_sha384_init(&ctx);
    axs_sha512_update(&ctx, data, len);
    axs_sha384_final(&ctx);
    for (int i = 0; i < 6; i++) {
        for (int k = 0; k < 8; k++) out[i * 8 + k] = (uint8_t)(ctx.h[i] >> (56 - k * 8));
    }
}
