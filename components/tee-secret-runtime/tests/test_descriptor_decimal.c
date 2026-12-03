/* I_Mortal public arithmetic fixtures only: no keys, files, network or guard setup. */
#include "../descriptor_decimal.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    const char *bad[] = {"", " ", " 1", "1 ", "+1", "-1", "-0", "00", "01",
        "0x1", "0b1", "1x", "1/2", "1\n", "1\t", "9999999999999999999999999999999999999999",
        "\x80", "\xff"};
    int value = -77;
    assert(imortal_parse_descriptor_decimal(NULL, &value) == -1 && value == -77);
    assert(imortal_parse_descriptor_decimal("1", NULL) == -1);
    for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
        value = -77;
        assert(imortal_parse_descriptor_decimal(bad[i], &value) == -1 && value == -77);
    }
    const int good[] = {0, 1, 2, 9, 10, 63, 64, 255, 1024, INT_MAX};
    char text[sizeof(int) * CHAR_BIT + 2];
    for (size_t i = 0; i < sizeof(good)/sizeof(good[0]); ++i) {
        int length = snprintf(text, sizeof(text), "%d", good[i]);
        assert(length > 0 && (size_t)length < sizeof(text));
        value = -77;
        assert(imortal_parse_descriptor_decimal(text, &value) == 0 && value == good[i]);
    }
    int length = snprintf(text, sizeof(text), "%u", (unsigned)INT_MAX + 1U);
    assert(length > 0 && (size_t)length < sizeof(text));
    value = -77;
    assert(imortal_parse_descriptor_decimal(text, &value) == -1 && value == -77);
    puts("I_Mortal descriptor decimal: 31 public checks passed");
    return 0;
}
