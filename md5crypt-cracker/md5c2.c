/* md5c2.c — native MD5 + md5crypt ($1$) mask brute backend for the cracker.
 *
 * Self-contained MD5 (RFC 1321) + md5crypt, ported to C from the verified
 * pure-Python implementation (md5crypt.py), so results are identical to
 * openssl/passlib. This avoids libcrypt, whose crypt_r() is far too slow
 * (~3k H/s/core) for serious brute force.
 *
 *   gcc -O3 -march=native -shared -fPIC -o md5c2.so md5c2.c
 *
 * Exposed symbol:
 *   uint64_t md5b_run(const char *target, const unsigned char *alpha,
 *                     const int *offsets, const int *sizes, int npos,
 *                     uint64_t start, uint64_t count,
 *                     char *found_out, size_t found_len)
 *
 * Enumerates indices [start, start+count) big-endian over per-position
 * alphabets (same mapping as index_to_word in python). On a match writes the
 * plaintext NUL-terminated into found_out and returns index+1; else returns 0.
 * Each call owns all state -> safe to call concurrently from multiple threads.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ MD5 -- */

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define F(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define G(x, y, z) (((x) & (z)) | ((y) & ~(z)))
#define H(x, y, z) ((x) ^ (y) ^ (z))
#define I(x, y, z) ((y) ^ ((x) | ~(z)))

static const uint32_t K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a,
    0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
    0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
    0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};

static const uint8_t R[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

static void md5_transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t M[16];
    int i, j, r;
    for (i = 0; i < 16; i++) {
        M[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) |
               ((uint32_t)block[i * 4 + 3] << 24);
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    /* 4 rounds x 16 steps, function fixed per round; shift/constant from table */
    for (r = 0; r < 4; r++) {
        int off = r * 16;
        for (j = 0; j < 16; j++) {
            int step = off + j;
            uint32_t f;
            int gi;
            if (r == 0) {
                f = F(b, c, d);
                gi = j;
            } else if (r == 1) {
                f = G(b, c, d);
                gi = (5 * j + 1) % 16;
            } else if (r == 2) {
                f = H(b, c, d);
                gi = (3 * j + 5) % 16;
            } else {
                f = I(b, c, d);
                gi = (7 * j) % 16;
            }
            f = f + a + K[step] + M[gi];
            a = d; d = c; c = b;
            b = b + ROTL(f, R[step]);
        }
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

/* ------------------------------------------------------------ md5crypt -- */

static const char B64_ALPHABET[] =
    "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static void h64_encode(const uint8_t final[16], char out[23]) {
    char *p = out;
#define TO64(v, n)                                          \
    do {                                                    \
        uint32_t tv = (v);                                  \
        for (int _i = 0; _i < (n); _i++) {                  \
            *(p++) = B64_ALPHABET[tv & 0x3F];               \
            tv >>= 6;                                       \
        }                                                   \
    } while (0)
    TO64(((uint32_t)final[0] << 16) | ((uint32_t)final[6] << 8) | final[12], 4);
    TO64(((uint32_t)final[1] << 16) | ((uint32_t)final[7] << 8) | final[13], 4);
    TO64(((uint32_t)final[2] << 16) | ((uint32_t)final[8] << 8) | final[14], 4);
    TO64(((uint32_t)final[3] << 16) | ((uint32_t)final[9] << 8) | final[15], 4);
    TO64(((uint32_t)final[4] << 16) | ((uint32_t)final[10] << 8) | final[5], 4);
    TO64(final[11], 2);
#undef TO64
    *p = 0;
}

/* one-shot MD5 of a byte buffer (any length, multi-block safe) */
static void md5_hash_st(const uint8_t *data, size_t len, uint8_t out[16],
                        uint32_t st[4]) {
    uint8_t blk[64];
    uint64_t bits;
    size_t rem = len;
    while (rem >= 64) {
        md5_transform(st, data);
        data += 64;
        rem -= 64;
    }
    /* build final padded block */
    memset(blk, 0, 64);
    memcpy(blk, data, rem);
    blk[rem] = 0x80;
    bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++)
        blk[56 + i] = (uint8_t)(bits >> (8 * i));
    md5_transform(st, blk);
    for (int i = 0; i < 4; i++) {
        out[i * 4] = (uint8_t)(st[i]);
        out[i * 4 + 1] = (uint8_t)(st[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(st[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(st[i] >> 24);
    }
}

static void md5_hash_small(const uint8_t *data, size_t len, uint8_t out[16]) {
    uint32_t st[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    md5_hash_st(data, len, out, st);
}

/* compute the 22-char checksum of pwd (len l) with salt s (0<=slen<=8) */
static void md5crypt_checksum(const char *pwd, size_t l,
                              const char *salt, size_t slen, char out[23]) {
    uint8_t db[16], da[16], dc[16];
    uint8_t msg[64];
    size_t m;

    /* db = md5(pwd + salt + pwd) */
    m = 0;
    memcpy(msg, pwd, l); m += l;
    memcpy(msg + m, salt, slen); m += slen;
    memcpy(msg + m, pwd, l); m += l;
    md5_hash_small(msg, m, db);

    /* a_ctx = md5(pwd + "$1$" + salt), then repeat_string(db,l), then bit loop.
     * Build the whole a_ctx message in one buffer. */
    m = 0;
    memcpy(msg, pwd, l); m += l;
    memcpy(msg + m, "$1$", 3); m += 3;
    memcpy(msg + m, salt, slen); m += slen;
    /* repeat_string(db, l): for l <= 16 this is db[0..l-1] */
    {
        size_t used = 0;
        while (used < l) {
            size_t take = 16;
            if (take > l - used) take = l - used;
            memcpy(msg + m, db, take); m += take;
            used += take;
        }
    }
    {
        size_t i = l;
        uint8_t evenchar = (uint8_t)pwd[0];
        while (i) {
            msg[m++] = (i & 1) ? 0 : evenchar;
            i >>= 1;
        }
    }
    md5_hash_small(msg, m, da);

    /* 1000 rounds; each round one block from {pwd|dc} + {salt} + {pwd} + {dc|pwd} */
    memcpy(dc, da, 16);
    for (int rnd = 0; rnd < 1000; rnd++) {
        m = 0;
        if (rnd & 1) { memcpy(msg, pwd, l); m += l; }
        else         { memcpy(msg, dc, 16); m += 16; }
        if (rnd % 3) { memcpy(msg + m, salt, slen); m += slen; }
        if (rnd % 7) { memcpy(msg + m, pwd, l); m += l; }
        if (rnd & 1) { memcpy(msg + m, dc, 16); m += 16; }
        else         { memcpy(msg + m, pwd, l); m += l; }
        md5_hash_small(msg, m, dc);
    }
    h64_encode(dc, out);
}

/* Exposed symbol: check a single candidate plaintext against a target hash.
 * Returns 1 if it matches, 0 otherwise (or -1 on malformed target).
 * Used by the wordlist attack. */
int md5b_check(const char *pwd, size_t pwd_len, const char *target) {
    const char *p1 = strchr(target, '$');
    const char *p2 = p1 ? strchr(p1 + 1, '$') : NULL;
    const char *p3 = p2 ? strchr(p2 + 1, '$') : NULL;
    if (!p1 || !p2 || !p3) return -1;
    size_t saltlen = (size_t)(p3 - target);           /* includes "$1$" */
    size_t tlen = strlen(target);
    const char *ck = target + (tlen - 22);
    char hash[23];
    md5crypt_checksum(pwd, pwd_len, target + 3, saltlen - 3, hash);
    return memcmp(hash, ck, 22) == 0 ? 1 : 0;
}

/* ------------------------------------------------------------ brute loop -- */

uint64_t md5b_run(const char *target, const unsigned char *alpha,
                  const int *offsets, const int *sizes, int npos,
                  uint64_t start, uint64_t count,
                  char *found_out, size_t found_len) {
    if (!target || !alpha || !offsets || !sizes || npos <= 0 || npos > 63)
        return (uint64_t)-1;
    if (!found_out || found_len < 2)
        return (uint64_t)-1;

    /* extract salt "$1$<salt>" and target 22-char checksum */
    const char *p1 = strchr(target, '$');
    const char *p2 = p1 ? strchr(p1 + 1, '$') : NULL;
    const char *p3 = p2 ? strchr(p2 + 1, '$') : NULL;
    if (!p1 || !p2 || !p3) return (uint64_t)-1;
    size_t saltlen = (size_t)(p3 - target);             /* includes "$1$" */
    /* checksum is the last 22 chars */
    size_t tlen = strlen(target);
    const char *ck = target + (tlen - 22);

    char cand[64];
    char hash[23];

    uint64_t i, end = start + count;
    for (i = start; i < end; i++) {
        uint64_t x = i;
        int pos;
        for (pos = npos - 1; pos >= 0; pos--) {
            int sz = sizes[pos];
            cand[pos] = (char)alpha[offsets[pos] + (int)(x % (uint64_t)sz)];
            x /= (uint64_t)sz;
        }
        cand[npos] = 0;

        md5crypt_checksum(cand, (size_t)npos, target + 3, saltlen - 3, hash);
        if (memcmp(hash, ck, 22) == 0) {
            size_t l = strlen(cand);
            if (found_len > l) {
                memcpy(found_out, cand, l);
                found_out[l] = 0;
            }
            return i + 1;
        }
    }
    return 0;
}
