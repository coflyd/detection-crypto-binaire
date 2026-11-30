/* ossl_chacha20poly1305: ChaCha20-Poly1305 AEAD (RFC 8439) through EVP. 256-bit key, 96-bit nonce,
 * 128-bit tag. Checks the round trip and the rejection of a modified ciphertext. */
#include "common.h"
#include <openssl/evp.h>

static int run(int enc, const unsigned char *key, const unsigned char *iv, const unsigned char *in, int n,
               unsigned char *out, unsigned char *tag) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l, f, ok;
    ok = EVP_CipherInit_ex(c, EVP_chacha20_poly1305(), NULL, key, iv, enc) == 1;
    if (!enc) ok &= EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1;
    ok &= EVP_CipherUpdate(c, out, &l, in, n) == 1;
    ok &= EVP_CipherFinal_ex(c, out + l, &f) == 1;
    if (enc) ok &= EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

int main(void) {
    unsigned char key[32], iv[12] = {7}, ct[32], back[32], tag[16];
    const unsigned char msg[32] = "a thirty-two byte long message!";
    for (int i = 0; i < 32; i++) key[i] = (unsigned char)i;
    CHECK(run(1, key, iv, msg, 32, ct, tag));
    CHECK(run(0, key, iv, ct, 32, back, tag) && memcmp(back, msg, 32) == 0);
    ct[0] ^= 1;
    CHECK(!run(0, key, iv, ct, 32, back, tag));          /* the tag must reject the altered ciphertext */
    puts("ossl_chacha20poly1305: round trip + rejection OK");
    return 0;
}
