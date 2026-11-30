/* neg_crc32_bitwise: bit-by-bit CRC-32 (IEEE 802.3), reflected polynomial 0xEDB88320 as an immediate.
 * A CRC is NOT cryptography: linear, keyless, it resists no adversary. */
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
    /* volatile: without it, clang -O2 COMPUTES the CRC at compile time (constant input) and the
     * binary no longer contains any CRC code -- observed on the corpus. */
    volatile size_t n = 9;
    CHECK(crc32((const uint8_t *)"123456789", n) == 0xCBF43926u);   /* standard check value */
    puts("neg_crc32_bitwise: CRC-32('123456789') = cbf43926 OK");
    return 0;
}
