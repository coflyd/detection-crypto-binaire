/* ossl_ecdsa_p256 : ECDSA sur P-256 (FIPS 186-5, SP 800-186) avec SHA-256, via EVP. */
#include "common.h"
#include <openssl/evp.h>

int main(void) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    CHECK(k);
    const unsigned char msg[] = "corpus";
    unsigned char sig[80]; size_t sl = sizeof sig;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    CHECK(EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, k) == 1);
    CHECK(EVP_DigestSign(m, sig, &sl, msg, sizeof msg) == 1);
    EVP_MD_CTX_reset(m);
    CHECK(EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, k) == 1);
    CHECK(EVP_DigestVerify(m, sig, sl, msg, sizeof msg) == 1);
    EVP_MD_CTX_free(m); EVP_PKEY_free(k);
    puts("ossl_ecdsa_p256: signature/verification OK");
    return 0;
}
