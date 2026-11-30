/* AES-128 single-block encryption, a textbook "byte by byte" implementation (FIPS 197).
 * The S-box is a parameter: the ref_/trap_ programs differ ONLY in where it comes from
 * (table in .rodata, computed at run time, or masked). This isolates the effect of the
 * representation on detection.
 * DO NOT USE IN PRODUCTION: key-dependent memory accesses (cache-timing leak, Bernstein 2005).
 * Acceptable here: it only produces a test binary and never protects a secret. */
#ifndef AES128_CORE_H
#define AES128_CORE_H
#include <stdint.h>
#include <string.h>

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); } /* x * {02} in GF(2^8) */

/* Key expansion, FIPS 197 section 5.2. Rcon[i] = x^(i-1) in GF(2^8). */
static void aes128_key_expansion(const uint8_t sbox[256], const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    uint8_t rcon = 0x01;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if (i % 16 == 0) {                         /* RotWord, SubWord, ^Rcon */
            uint8_t u = t[0];
            t[0] = sbox[t[1]] ^ rcon; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[u];
            rcon = xtime(rcon);
        }
        for (int j = 0; j < 4; j++) rk[i + j] = rk[i - 16 + j] ^ t[j];
    }
}

static void aes128_encrypt_block(const uint8_t sbox[256], const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];          /* initial AddRoundKey */
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) t[i] = sbox[s[i]];           /* SubBytes */
        for (int c = 0; c < 4; c++)                              /* ShiftRows: row r rotated by r */
            for (int row = 0; row < 4; row++) s[4 * c + row] = t[4 * ((c + row) % 4) + row];
        if (r != 10)                                             /* MixColumns (not in the last round) */
            for (int c = 0; c < 4; c++) {
                uint8_t *a = s + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], x = a0 ^ a1 ^ a2 ^ a3;
                a[0] ^= x ^ xtime(a0 ^ a1); a[1] ^= x ^ xtime(a1 ^ a2);
                a[2] ^= x ^ xtime(a2 ^ a3); a[3] ^= x ^ xtime(a3 ^ a0);
            }
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * r + i];     /* AddRoundKey */
    }
    memcpy(out, s, 16);
}

/* FIPS 197 test vector, appendix C.1. Returns 0 when the encryption is correct. */
static int aes128_selftest(const uint8_t sbox[256]) {
    static const uint8_t key[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    static const uint8_t pt[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    static const uint8_t ct[16] = {0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};
    uint8_t rk[176], out[16];
    aes128_key_expansion(sbox, key, rk);
    aes128_encrypt_block(sbox, rk, pt, out);
    return memcmp(out, ct, 16) != 0;
}
#endif
