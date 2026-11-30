/* mbed_ecdsa_p256: ECDSA P-256 (secp256r1) + SHA-256 through mbedTLS 3.6; randomness from
 * CTR_DRBG (AES-256) fed by the entropy accumulator (SHA-512). */
#include "common.h"
#include <mbedtls/ecdsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

int main(void) {
    mbedtls_entropy_context ent; mbedtls_ctr_drbg_context drbg; mbedtls_ecdsa_context ec;
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg); mbedtls_ecdsa_init(&ec);
    CHECK(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"corpus", 6) == 0);
    CHECK(mbedtls_ecdsa_genkey(&ec, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &drbg) == 0);
    unsigned char h[32], sig[MBEDTLS_ECDSA_MAX_LEN]; size_t sl;
    CHECK(mbedtls_sha256((const unsigned char *)"corpus", 6, h, 0) == 0);
    CHECK(mbedtls_ecdsa_write_signature(&ec, MBEDTLS_MD_SHA256, h, 32, sig, sizeof sig, &sl,
                                        mbedtls_ctr_drbg_random, &drbg) == 0);
    CHECK(mbedtls_ecdsa_read_signature(&ec, h, 32, sig, sl) == 0);
    mbedtls_ecdsa_free(&ec); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
    puts("mbed_ecdsa_p256: signature/verification OK");
    return 0;
}
