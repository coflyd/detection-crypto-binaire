/* Outils communs aux programmes du corpus.
 * Chaque programme vérifie un vecteur de test officiel (KAT) ou un aller-retour :
 * c'est notre preuve que le binaire fait vraiment ce que la vérité terrain annonce. */
#ifndef CORPUS_COMMON_H
#define CORPUS_COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "ECHEC %s:%d: %s\n", __FILE__, __LINE__, #c); return 1; } } while (0)

__attribute__((unused))
static void hexprint(const char *label, const unsigned char *b, size_t n) {
    printf("%s=", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

/* Compare n octets à une chaîne hexadécimale de 2n caractères. */
__attribute__((unused))
static int hexeq(const unsigned char *b, size_t n, const char *hex) {
    if (strlen(hex) != 2 * n) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1 || v != b[i]) return 0;
    }
    return 1;
}
#endif
