/* bear_sha256: SHA-256 through BearSSL 0.6 (br_sha256). KAT "abc". */
#include "common.h"
#include <bearssl.h>

int main(void) {
    br_sha256_context c; unsigned char d[32];
    br_sha256_init(&c); br_sha256_update(&c, "abc", 3); br_sha256_out(&c, d);
    CHECK(hexeq(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    puts("bear_sha256: KAT OK");
    return 0;
}
