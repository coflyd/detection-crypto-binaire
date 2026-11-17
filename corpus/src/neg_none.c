/* neg_none : témoin négatif, aucune cryptographie. Toute détection ici est un faux positif. */
#include "common.h"

static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

int main(void) {
    int v[] = { 42, 7, 19, 3, 88, 1 };
    qsort(v, 6, sizeof v[0], cmp);
    for (int i = 0; i < 6; i++) printf("%d ", v[i]);
    puts("\nneg_none: tri OK");
    return 0;
}
