/* neg_sqlite: a realistic NON-cryptographic program (SQLite 3.45, about 1 MiB of code when
 * linked statically). It brings large tables and many constants that are not cryptography, so
 * that the precision of the detector is measured on something harder than a 15 KiB toy.
 * The ground truth is still taken from the symbols: if SQLite embeds a primitive, it counts. */
#include "common.h"
#include <sqlite3.h>

static int sum_cb(void *acc, int n, char **v, char **col) {
    (void)n; (void)col; *(int *)acc = atoi(v[0]); return 0;
}

int main(void) {
    sqlite3 *db; int total = -1;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (1),(2),(39);", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "SELECT SUM(x) FROM t;", sum_cb, &total, NULL) == SQLITE_OK && total == 42);
    sqlite3_close(db);
    printf("neg_sqlite: SQLite %s, SUM = 42 OK\n", sqlite3_libversion());
    return 0;
}
