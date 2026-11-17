/* trap_aesni : AES-128 via les instructions matérielles AES-NI (Intel, Gueron 2010).
 * La S-box est dans le processeur : rien à trouver en mémoire. Faux négatif attendu
 * pour les constantes ; détectable par les opcodes (aesenc, aeskeygenassist). */
#include "common.h"
#include <wmmintrin.h>
#include <cpuid.h>

#define EXPAND(k, rcon) expand_step(k, _mm_aeskeygenassist_si128(k, rcon))
static __m128i expand_step(__m128i k, __m128i kg) {
    kg = _mm_shuffle_epi32(kg, 0xff);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, kg);
}

int main(void) {
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d) || !(c & bit_AES)) { puts("trap_aesni: AES-NI absent, test sauté"); return 0; }
    static const uint8_t key[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    static const uint8_t pt[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    __m128i rk[11];
    rk[0] = _mm_loadu_si128((const __m128i *)key);
    rk[1] = EXPAND(rk[0], 0x01); rk[2] = EXPAND(rk[1], 0x02); rk[3] = EXPAND(rk[2], 0x04);
    rk[4] = EXPAND(rk[3], 0x08); rk[5] = EXPAND(rk[4], 0x10); rk[6] = EXPAND(rk[5], 0x20);
    rk[7] = EXPAND(rk[6], 0x40); rk[8] = EXPAND(rk[7], 0x80); rk[9] = EXPAND(rk[8], 0x1b);
    rk[10] = EXPAND(rk[9], 0x36);
    __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i *)pt), rk[0]);
    for (int r = 1; r < 10; r++) s = _mm_aesenc_si128(s, rk[r]);
    s = _mm_aesenclast_si128(s, rk[10]);
    uint8_t out[16];
    _mm_storeu_si128((__m128i *)out, s);
    CHECK(hexeq(out, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));
    puts("trap_aesni: KAT FIPS-197 C.1 OK");
    return 0;
}
