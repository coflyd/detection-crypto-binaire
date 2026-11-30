/* neg_crc32_zlib: CRC-32 through zlib (256-word table derived from the polynomial). Not cryptographic. */
#include "common.h"
#include <zlib.h>

int main(void) {
    uLong c = crc32(0L, (const Bytef *)"123456789", 9);
    CHECK(c == 0xCBF43926uL);
    printf("neg_crc32_zlib: zlib %s, CRC-32 OK\n", zlibVersion());
    return 0;
}
