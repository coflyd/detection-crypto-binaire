/* trap_runtime_sbox : même AES-128, mais la S-box est CALCULÉE au démarrage
 * (inverse dans GF(2^8) puis transformation affine, FIPS 197 §5.1.1).
 * Aucune table dans le fichier : faux négatif attendu pour la détection par constantes. */
#include "common.h"
#include "aes128_core.h"

static uint8_t gmul(uint8_t a, uint8_t b) {           /* produit dans GF(2^8) mod x^8+x^4+x^3+x+1 */
    uint8_t p = 0;
    while (b) { if (b & 1) p ^= a; a = xtime(a); b >>= 1; }
    return p;
}
static uint8_t ginv(uint8_t a) {                      /* a^254 = a^-1 (et 0 -> 0) */
    uint8_t r = 1;
    for (int i = 0; i < 254; i++) r = gmul(r, a);
    return a ? r : 0;
}
static uint8_t rotl8(uint8_t x, int s) { return (uint8_t)((x << s) | (x >> (8 - s))); }

int main(void) {
    uint8_t sbox[256];
    for (int i = 0; i < 256; i++) {
        uint8_t b = ginv((uint8_t)i);
        sbox[i] = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;  /* affine */
    }
    CHECK(aes128_selftest(sbox) == 0);
    puts("trap_runtime_sbox: KAT FIPS-197 C.1 OK");
    return 0;
}
