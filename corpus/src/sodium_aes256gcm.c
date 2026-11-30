/* sodium_aes256gcm: libsodium's AES-256-GCM. This implementation ONLY exists with AES-NI
 * (+ PCLMULQDQ): no S-box anywhere in the library. A real-world trap, not a fabricated one. */
#include "common.h"
#include <sodium.h>

int main(void) {
    CHECK(sodium_init() >= 0);
    if (!crypto_aead_aes256gcm_is_available()) { puts("sodium_aes256gcm: no AES-NI on this CPU, test skipped"); return 0; }
    unsigned char k[32] = {0}, n[12] = {0}, m[16] = {0}, c[32];
    unsigned long long cl;
    CHECK(crypto_aead_aes256gcm_encrypt(c, &cl, m, 16, NULL, 0, NULL, n, k) == 0 && cl == 32);
    CHECK(hexeq(c, 16, "cea7403d4d606b6e074ec5d3baf39d18"));        /* GCM test case 14 */
    CHECK(hexeq(c + 16, 16, "d0d1c8a799996bf0265b98b5d48ab919"));
    puts("sodium_aes256gcm: KAT GCM test case 14 OK");
    return 0;
}
