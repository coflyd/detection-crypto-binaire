/* sodium_aes256gcm : AES-256-GCM de libsodium. Cette implémentation n'existe QU'EN AES-NI
 * (+ PCLMULQDQ) : aucune S-box dans la bibliothèque. Cas « piège » réel, pas fabriqué. */
#include "common.h"
#include <sodium.h>

int main(void) {
    CHECK(sodium_init() >= 0);
    if (!crypto_aead_aes256gcm_is_available()) { puts("sodium_aes256gcm: AES-NI absent, test sauté"); return 0; }
    unsigned char k[32] = {0}, n[12] = {0}, m[16] = {0}, c[32];
    unsigned long long cl;
    CHECK(crypto_aead_aes256gcm_encrypt(c, &cl, m, 16, NULL, 0, NULL, n, k) == 0 && cl == 32);
    CHECK(hexeq(c, 16, "cea7403d4d606b6e074ec5d3baf39d18"));        /* GCM test case 14 */
    CHECK(hexeq(c + 16, 16, "d0d1c8a799996bf0265b98b5d48ab919"));
    puts("sodium_aes256gcm: KAT GCM test case 14 OK");
    return 0;
}
