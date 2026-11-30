/* mbed_rsa2048_sign: RSA-2048, e = 65537, PKCS#1 v1.5 signature + SHA-256 (mbedTLS 3.6).
 * Randomness comes from CTR_DRBG (SP 800-90A, based on AES-256) fed by the entropy accumulator
 * (SHA-512): AES and SHA-512 are therefore ALSO used, and the ground truth says so. */
#include "common.h"
#include <mbedtls/rsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

int main(void) {
    mbedtls_entropy_context ent; mbedtls_ctr_drbg_context drbg; mbedtls_rsa_context rsa;
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg); mbedtls_rsa_init(&rsa);
    CHECK(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"corpus", 6) == 0);
    CHECK(mbedtls_rsa_set_padding(&rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_SHA256) == 0);
    CHECK(mbedtls_rsa_gen_key(&rsa, mbedtls_ctr_drbg_random, &drbg, 2048, 65537) == 0);
    unsigned char h[32], sig[256];
    CHECK(mbedtls_sha256((const unsigned char *)"corpus", 6, h, 0) == 0);
    CHECK(mbedtls_rsa_pkcs1_sign(&rsa, mbedtls_ctr_drbg_random, &drbg, MBEDTLS_MD_SHA256, 32, h, sig) == 0);
    CHECK(mbedtls_rsa_pkcs1_verify(&rsa, MBEDTLS_MD_SHA256, 32, h, sig) == 0);
    mbedtls_rsa_free(&rsa); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
    puts("mbed_rsa2048_sign: signature/verification OK");
    return 0;
}
