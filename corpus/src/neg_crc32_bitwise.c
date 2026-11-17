/* neg_crc32_bitwise : CRC-32 (IEEE 802.3) bit à bit, polynôme réfléchi 0xEDB88320 en immédiat.
 * Le CRC N'EST PAS de la cryptographie : linéaire, sans clé, ne résiste à aucun adversaire. */
#include "common.h"

static uint32_t crc32(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return ~c;
}

int main(void) {
    /* volatile : sans lui, clang -O2 CALCULE le CRC à la compilation (entrée constante) et le
     * binaire ne contient plus aucun code CRC -- constaté sur le corpus, cf. leçon 5 §4. */
    volatile size_t n = 9;
    CHECK(crc32((const uint8_t *)"123456789", n) == 0xCBF43926u);   /* valeur de contrôle standard */
    puts("neg_crc32_bitwise: CRC-32('123456789') = cbf43926 OK");
    return 0;
}
