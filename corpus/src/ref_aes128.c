/* ref_aes128: textbook AES-128, S-box as a constant table (.rodata).
 * Baseline case: detection by constants MUST succeed here. */
#include "common.h"
#include "aes_sbox.h"
#include "aes128_core.h"

static const uint8_t SBOX[256] = AES_SBOX_INIT;

int main(void) {
    CHECK(aes128_selftest(SBOX) == 0);
    puts("ref_aes128: KAT FIPS-197 C.1 OK");
    return 0;
}
