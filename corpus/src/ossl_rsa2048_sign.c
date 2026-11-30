/* ossl_rsa2048_sign: RSA-2048 key generation (e = 65537), PKCS#1 v1.5 signature with SHA-256
 * (RFC 8017 section 8.2), verification. 2048 bits: NIST SP 800-57 minimum until 2030.
 * The padding is set EXPLICITLY (it is also OpenSSL's default) so that the code visibly does
 * what the report announces. */
#include "common.h"
#include <openssl/evp.h>
#include <openssl/rsa.h>

int main(void) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    CHECK(k);
    const unsigned char msg[] = "corpus";
    unsigned char sig[256]; size_t sl = sizeof sig;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    CHECK(EVP_DigestSignInit(m, &pc, EVP_sha256(), NULL, k) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PADDING) == 1);
    CHECK(EVP_DigestSign(m, sig, &sl, msg, sizeof msg) == 1 && sl == 256);
    EVP_MD_CTX_reset(m);
    CHECK(EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, k) == 1);
    CHECK(EVP_DigestVerify(m, sig, sl, msg, sizeof msg) == 1);
    EVP_MD_CTX_free(m); EVP_PKEY_free(k);
    puts("ossl_rsa2048_sign: signature/verification OK");
    return 0;
}
