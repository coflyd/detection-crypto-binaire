/* ossl_rsa2048_sign : génération RSA-2048 (e = 65537), signature PKCS#1 v1.5 avec SHA-256
 * (RFC 8017 §8.2), vérification. 2048 bits : minimum recommandé ANSSI/NIST jusqu'en 2030. */
#include "common.h"
#include <openssl/evp.h>

int main(void) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    CHECK(k);
    const unsigned char msg[] = "corpus";
    unsigned char sig[256]; size_t sl = sizeof sig;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    CHECK(EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, k) == 1);   /* padding par défaut : PKCS#1 v1.5 */
    CHECK(EVP_DigestSign(m, sig, &sl, msg, sizeof msg) == 1 && sl == 256);
    EVP_MD_CTX_reset(m);
    CHECK(EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, k) == 1);
    CHECK(EVP_DigestVerify(m, sig, sl, msg, sizeof msg) == 1);
    EVP_MD_CTX_free(m); EVP_PKEY_free(k);
    puts("ossl_rsa2048_sign: signature/verification OK");
    return 0;
}
