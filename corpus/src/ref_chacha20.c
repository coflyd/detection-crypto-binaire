/* ref_chacha20: ChaCha20 (RFC 8439 sections 2.3-2.4), 256-bit key, 96-bit nonce, 32-bit counter.
 * The first 4 words of the state are the constant "expand 32-byte k" read in little-endian:
 * 0x61707865 0x3320646e 0x79622d32 0x6b206574 (same constant as Salsa20, Bernstein 2008). */
#include "common.h"

#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) (a += b, d ^= a, d = ROTL(d,16), c += d, b ^= c, b = ROTL(b,12), \
                        a += b, d ^= a, d = ROTL(d, 8), c += d, b ^= c, b = ROTL(b, 7))

static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    for (int i = 0; i < 8; i++) s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    for (int i = 0; i < 3; i++) s[13 + i] = le32(nonce + 4 * i);
    uint32_t x[16];
    memcpy(x, s, sizeof x);
    for (int i = 0; i < 10; i++) {                      /* 20 rounds = 10 double rounds */
        QR(x[0], x[4], x[ 8], x[12]); QR(x[1], x[5], x[ 9], x[13]);
        QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[ 8], x[13]); QR(x[3], x[4], x[ 9], x[14]);
    }
    for (int i = 0; i < 16; i++) { uint32_t v = x[i] + s[i]; for (int j = 0; j < 4; j++) out[4*i+j] = (uint8_t)(v >> (8*j)); }
}

int main(void) {
    /* RFC 8439 section 2.4.2: key 00..1f, nonce 00:00:00:00:00:00:00:4a:00:00:00:00, counter 1. */
    uint8_t key[32], nonce[12] = {0,0,0,0,0,0,0,0x4a,0,0,0,0}, ks[64], ct[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    chacha20_block(key, 1, nonce, ks);
    for (int i = 0; i < 16; i++) ct[i] = (uint8_t)pt[i] ^ ks[i];
    CHECK(hexeq(ct, 16, "6e2e359a2568f98041ba0728dd0d6981"));
    puts("ref_chacha20: KAT RFC 8439 2.4.2 OK");
    return 0;
}
