#include <assert.h>
#include <stdio.h>
#include <sqlite3.h>
#ifdef SIMULATED_CONFIG_RESULT
// Reproduce Apple's unsupported-switch response while using real SQLite for
// all other operations and its actual OMIT_LOAD_EXTENSION compile metadata.
static int unsupported_loader(sqlite3 *db, int option, int value, int *actual) {
    if (option == SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION) {
#ifdef SIMULATED_ACTUAL
        *actual = SIMULATED_ACTUAL;
#endif
        return SIMULATED_CONFIG_RESULT;
    }
    return sqlite3_db_config(db, option, value, actual);
}
#define sqlite3_db_config unsupported_loader
#endif
#include "shim.h"
int main(void) {
    sqlite3 *db = NULL;
    assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
    int actual = -1;
    int omitted = sqlite3_compileoption_used("OMIT_LOAD_EXTENSION");
    (void)imortal_sqlite_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 1, &actual);
    int disabled = imortal_sqlite_disable_extension_loading(db);
#ifdef SIMULATED_CONFIG_RESULT
#if SIMULATED_CONFIG_RESULT == SQLITE_MISUSE || SIMULATED_CONFIG_RESULT == SQLITE_ERROR
#ifdef SIMULATED_ACTUAL
    assert(disabled != SQLITE_OK);
#else
    assert((disabled == SQLITE_OK) == omitted);
#endif
#else
    assert(disabled != SQLITE_OK);
#endif
#else
    assert(disabled == SQLITE_OK);
#endif
    actual = -1;
    int rc = imortal_sqlite_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, -1, &actual);
    if (rc == SQLITE_OK) {
        assert(rc == SQLITE_OK && actual == 0);
    }
    assert(sqlite3_exec(db, "SELECT load_extension('synthetic-unavailable')", NULL, NULL, NULL) != SQLITE_OK);
    actual = -1;
    assert(imortal_sqlite_db_config(db, 99999, 0, &actual) != SQLITE_OK);
    assert(imortal_sqlite_disable_extension_loading(NULL) == SQLITE_MISUSE);
    assert(sqlite3_close(db) == SQLITE_OK);
    printf("extension_loader_policy_passed omitted=%d\n", omitted);
    return 0;
}
