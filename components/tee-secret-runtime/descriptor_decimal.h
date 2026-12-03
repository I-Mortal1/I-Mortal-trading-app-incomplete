#ifndef IMORTAL_DESCRIPTOR_DECIMAL_H
#define IMORTAL_DESCRIPTOR_DECIMAL_H
#include <limits.h>
#include <stddef.h>

/* I_Mortal canonical /proc descriptor names. No locale, errno, libc parser,
 * allocation or signing authority. Output is untouched on rejection. */
static inline int imortal_parse_descriptor_decimal(const char *name, int *output) {
    if (!name || !output || name[0] == '\0') return -1;
    if (name[0] == '0' && name[1] != '\0') return -1;
    unsigned value = 0;
    /* An int descriptor cannot need more decimal digits than its bit width.
     * This bound is portable across the five clients' native C toolchains. */
    for (size_t i = 0; i < sizeof(int) * CHAR_BIT; ++i) {
        const unsigned char c = (unsigned char)name[i];
        if (c == '\0') { *output = (int)value; return 0; }
        if (c < '0' || c > '9') return -1;
        const unsigned digit = (unsigned)(c - '0');
        if (value > ((unsigned)INT_MAX - digit) / 10U) return -1;
        value = value * 10U + digit;
    }
    return -1;
}
#endif
