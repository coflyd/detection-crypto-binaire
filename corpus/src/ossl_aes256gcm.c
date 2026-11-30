/* ossl_aes256gcm: AES-256-GCM through the EVP API of OpenSSL 3.0.
 * 256-bit key, 96-bit IV (size recommended by NIST SP 800-38D section 5.2.1.1), 128-bit tag.
 * KAT: McGrew & Viega, "The Galois/Counter Mode of Operation", test case 14 (K=0^256, IV=0^96, P=0^128).
 * The all-zero key and IV come from the test vector: never reuse a (key, IV) pair in real use. */
#include "common.h"
#include <openssl/evp.h>

int main(void) {
    unsigned char key[32] = {0}, iv[12] = {0}, pt[16] = {0}, ct[16], tag[16];
    int len, fin;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) == 1);
    CHECK(EVP_EncryptUpdate(ctx, ct, &len, pt, sizeof pt) == 1);
    CHECK(EVP_EncryptFinal_ex(ctx, ct + len, &fin) == 1);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
    CHECK(hexeq(ct, 16, "cea7403d4d606b6e074ec5d3baf39d18"));
    CHECK(hexeq(tag, 16, "d0d1c8a799996bf0265b98b5d48ab919"));
    puts("ossl_aes256gcm: KAT GCM test case 14 OK");
    return 0;
}
