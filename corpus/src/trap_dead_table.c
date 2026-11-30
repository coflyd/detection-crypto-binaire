/* trap_dead_table: NO cryptography is executed, but the AES S-box is present in the binary
 * (attribute "used": the compiler keeps it although nothing reads it).
 * "A table of constants is not a call" (assignment 9.3): expected false positive without the
 * reference filter. This trap is the one used to CHOOSE the filter margin. */
#include "common.h"
#include "aes_sbox.h"

__attribute__((used)) static const uint8_t UNUSED_SBOX[256] = AES_SBOX_INIT;

int main(void) {
    puts("trap_dead_table: no cryptography here");
    return 0;
}
