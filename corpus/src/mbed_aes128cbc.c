/* mbed_aes128cbc: AES-128-CBC through mbedTLS 3.6 (legacy mbedtls_aes_* API), no padding
 * (exactly one block). KAT NIST SP 800-38A F.2.1 (CBC-AES128.Encrypt, first block). */
#include "common.h"
#include <mbedtls/aes.h>

int main(void) {
    unsigned char key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    unsigned char iv[16], pt[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a}, ct[16];
    for (int i = 0; i < 16; i++) iv[i] = (unsigned char)i;
    mbedtls_aes_context a; mbedtls_aes_init(&a);
    CHECK(mbedtls_aes_setkey_enc(&a, key, 128) == 0);
    CHECK(mbedtls_aes_crypt_cbc(&a, MBEDTLS_AES_ENCRYPT, 16, iv, pt, ct) == 0);
    mbedtls_aes_free(&a);
    CHECK(hexeq(ct, 16, "7649abac8119b246cee98e9b12e9197d"));
    puts("mbed_aes128cbc: KAT SP 800-38A F.2.1 OK");
    return 0;
}
