/* trap_dead_table : AUCUNE crypto exécutée, mais la S-box AES est présente dans le binaire
 * (attribut used : le compilateur la garde alors que rien ne la lit).
 * « Une table de constantes n'est pas un appel » : faux positif attendu sans filtre de références. */
#include "common.h"
#include "aes_sbox.h"

__attribute__((used)) static const uint8_t UNUSED_SBOX[256] = AES_SBOX_INIT;

int main(void) {
    puts("trap_dead_table: aucune crypto ici");
    return 0;
}
