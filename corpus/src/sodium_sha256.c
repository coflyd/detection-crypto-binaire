/* sodium_sha256: SHA-256 through crypto_hash_sha256 (libsodium 1.0.18). KAT "abc". */
#include "common.h"
#include <sodium.h>

int main(void) {
    CHECK(sodium_init() >= 0);
    unsigned char d[32];
    crypto_hash_sha256(d, (const unsigned char *)"abc", 3);
    CHECK(hexeq(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    puts("sodium_sha256: KAT OK");
    return 0;
}
