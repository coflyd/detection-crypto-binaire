/* sodium_ed25519 : signature Ed25519 (RFC 8032) via crypto_sign_detached.
 * Ed25519 utilise SHA-512 en interne (RFC 8032 §5.1) : la vérité terrain le mentionne. */
#include "common.h"
#include <sodium.h>

int main(void) {
    CHECK(sodium_init() >= 0);
    unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES], sig[crypto_sign_BYTES];
    const unsigned char m[] = "corpus";
    crypto_sign_keypair(pk, sk);
    CHECK(crypto_sign_detached(sig, NULL, m, sizeof m, sk) == 0);
    CHECK(crypto_sign_verify_detached(sig, m, sizeof m, pk) == 0);
    puts("sodium_ed25519: signature/verification OK");
    return 0;
}
