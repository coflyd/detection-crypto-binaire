/* bear_aes_ct_cbc : AES-128-CBC avec l'implémentation « aes_ct » de BearSSL 0.6 :
 * AES BITSLICÉ à temps constant (Käsper & Schwabe 2009 ; Pornin). La S-box est calculée
 * par un circuit booléen (Boyar-Peralta), elle n'existe jamais en mémoire. Faux négatif attendu. */
#include "common.h"
#include <bearssl.h>

int main(void) {
    unsigned char key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    unsigned char iv[16], buf[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
    for (int i = 0; i < 16; i++) iv[i] = (unsigned char)i;
    br_aes_ct_cbcenc_keys ctx;
    br_aes_ct_cbcenc_init(&ctx, key, sizeof key);
    br_aes_ct_cbcenc_run(&ctx, iv, buf, sizeof buf);
    CHECK(hexeq(buf, 16, "7649abac8119b246cee98e9b12e9197d"));
    puts("bear_aes_ct_cbc: KAT SP 800-38A F.2.1 OK");
    return 0;
}
