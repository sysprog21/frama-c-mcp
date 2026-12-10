/* Scoped Typed WP cases. See docs/test-reports/wp-bitfield-encodings.md. */

struct Fields {
    signed int narrow_signed : 3;
    unsigned int narrow_unsigned : 3;
    signed int full_width : 32;
    int ordinary;
};

/*@ requires \valid(s) && 4 <= value <= 7;
    assigns s->narrow_signed;
    ensures s->narrow_signed == value;
 */
void set_signed(struct Fields *s, int value)
{
    s->narrow_signed = value;
}

/*@ requires \valid(s) && 8 <= value <= 15;
    assigns s->narrow_unsigned;
    ensures s->narrow_unsigned == value;
 */
void set_unsigned(struct Fields *s, unsigned int value)
{
    s->narrow_unsigned = value;
}

/*@ requires \valid(s) && 4 <= value <= 7;
    assigns s->full_width;
    ensures s->full_width == value;
 */
void set_full(struct Fields *s, int value)
{
    s->full_width = value;
}

/*@ requires \valid(s) && 4 <= value <= 7;
    assigns s->ordinary;
    ensures s->ordinary == value;
 */
void set_other(struct Fields *s, int value)
{
    s->ordinary = value;
}

#ifdef NATIVE_CONTROL
#include <assert.h>
#include <limits.h>

int main(void)
{
    _Static_assert(sizeof(int) * CHAR_BIT == 32, "fixture uses 32-bit int");
    struct Fields fields = {0};

    for (int value = 4; value <= 7; ++value) {
        set_signed(&fields, value);
        assert(fields.narrow_signed == value - 8);
        set_full(&fields, value);
        assert(fields.full_width == value);
        set_other(&fields, value);
        assert(fields.ordinary == value);
    }
    for (unsigned int value = 8; value <= 15; ++value) {
        set_unsigned(&fields, value);
        assert(fields.narrow_unsigned == value - 8);
    }
}
#endif
