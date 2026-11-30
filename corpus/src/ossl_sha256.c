/* ossl_sha256: SHA-256 through EVP_Digest (OpenSSL 3.0). KAT FIPS 180-4 "abc". */
#include "common.h"
#include <openssl/evp.h>

int main(void) {
    unsigned char d[32]; unsigned int n;
    CHECK(EVP_Digest("abc", 3, d, &n, EVP_sha256(), NULL) == 1 && n == 32);
    CHECK(hexeq(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    puts("ossl_sha256: KAT OK");
    return 0;
}
