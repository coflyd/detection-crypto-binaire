/* sodium_chacha20poly1305: ChaCha20-Poly1305 IETF AEAD (RFC 8439) through libsodium 1.0.18. */
#include "common.h"
#include <sodium.h>

int main(void) {
    CHECK(sodium_init() >= 0);
    unsigned char k[crypto_aead_chacha20poly1305_ietf_KEYBYTES], n[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {0};
    const unsigned char m[] = "plaintext message";
    unsigned char c[sizeof m + crypto_aead_chacha20poly1305_ietf_ABYTES], back[sizeof m];
    unsigned long long cl, ml;
    crypto_aead_chacha20poly1305_ietf_keygen(k);
    CHECK(crypto_aead_chacha20poly1305_ietf_encrypt(c, &cl, m, sizeof m, NULL, 0, NULL, n, k) == 0);
    CHECK(crypto_aead_chacha20poly1305_ietf_decrypt(back, &ml, NULL, c, cl, NULL, 0, n, k) == 0);
    CHECK(ml == sizeof m && memcmp(back, m, ml) == 0);
    c[0] ^= 1;
    CHECK(crypto_aead_chacha20poly1305_ietf_decrypt(back, &ml, NULL, c, cl, NULL, 0, n, k) != 0);
    puts("sodium_chacha20poly1305: round trip + rejection OK");
    return 0;
}
