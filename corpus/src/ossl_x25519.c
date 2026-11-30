/* ossl_x25519: X25519 key exchange (RFC 7748) between two generated key pairs, through EVP.
 * Indirect use: key generation draws randomness from OpenSSL's CTR-DRBG (AES-256). */
#include "common.h"
#include <openssl/evp.h>

static int derive(EVP_PKEY *mine, EVP_PKEY *peer, unsigned char out[32]) {
    size_t n = 32; EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(mine, NULL);
    int ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1
                && EVP_PKEY_derive(c, out, &n) == 1 && n == 32;
    EVP_PKEY_CTX_free(c);
    return ok;
}

int main(void) {
    EVP_PKEY *a = EVP_PKEY_Q_keygen(NULL, NULL, "X25519"), *b = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    unsigned char ka[32], kb[32];
    CHECK(a && b && derive(a, b, ka) && derive(b, a, kb) && memcmp(ka, kb, 32) == 0);
    puts("ossl_x25519: identical shared secret OK");
    return 0;
}
