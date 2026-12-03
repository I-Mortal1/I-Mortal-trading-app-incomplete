#ifndef IMORTAL_CSQLITE_SHIM_H
#define IMORTAL_CSQLITE_SHIM_H
#include <stddef.h>
#include <sqlite3.h>
// Swift cannot call the variadic sqlite3_db_config API directly. Only the
// integer-valued security options are used by the shared native policy.
static inline int imortal_sqlite_db_config(sqlite3 *db, int option, int value, int *actual) {
    return sqlite3_db_config(db, option, value, actual);
}
// Apple can omit the entire extension loader. In that case db_config has no
// switch to set and returns ERROR/MISUSE without writing its result. Accept only
// that exact compiled-out state; never make other unsupported settings succeed.
static inline int imortal_sqlite_disable_extension_loading(sqlite3 *db) {
    if (db == NULL) return SQLITE_MISUSE;
    int actual = -1;
    int result = sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, &actual);
    if (result == SQLITE_OK) return actual == 0 ? SQLITE_OK : SQLITE_ERROR;
    if ((result == SQLITE_ERROR || result == SQLITE_MISUSE) && actual == -1 &&
        sqlite3_compileoption_used("OMIT_LOAD_EXTENSION") == 1) return SQLITE_OK;
    return result;
}
#endif
