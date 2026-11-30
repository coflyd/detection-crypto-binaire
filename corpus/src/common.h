/* Helpers shared by the corpus programs.
 * Every program checks an official test vector (KAT) or a round trip: this is our proof that
 * the binary really does what the ground truth claims (assignment, section 1.3: "your code must
 * do what your report announces"). */
#ifndef CORPUS_COMMON_H
#define CORPUS_COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #c); return 1; } } while (0)

__attribute__((unused))
static void hexprint(const char *label, const unsigned char *b, size_t n) {
    printf("%s=", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

/* Compare n bytes with a hexadecimal string of 2n characters. */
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
