/* mbed_sha256: SHA-256 through mbedtls_sha256 (mbedTLS 3.6). KAT "abc". */
#include "common.h"
#include <mbedtls/sha256.h>

int main(void) {
    unsigned char d[32];
    CHECK(mbedtls_sha256((const unsigned char *)"abc", 3, d, 0) == 0);   /* 0 = SHA-256, 1 = SHA-224 */
    CHECK(hexeq(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    puts("mbed_sha256: KAT OK");
    return 0;
}
