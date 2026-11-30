/* ossl_sha512: SHA-512 through EVP_Digest (OpenSSL 3.0). KAT FIPS 180-4 "abc". */
#include "common.h"
#include <openssl/evp.h>

int main(void) {
    unsigned char d[64]; unsigned int n;
    CHECK(EVP_Digest("abc", 3, d, &n, EVP_sha512(), NULL) == 1 && n == 64);
    CHECK(hexeq(d, 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
    puts("ossl_sha512: KAT OK");
    return 0;
}
