/*
 * A signed int:3 bit-field assigned 0..7 and asserted equal to the value.
 *
 * Measured with -wp -wp-model Typed and no -wp-rte: Frama-C 33.0 proves 4 of 4
 * and prints no bit-field warning (32.1 is reported to do the same; it was not
 * run here). 34.0 beta proves 4 of 4 and prints
 * "[wp:unsupported:bitfield] Accessing bitfields with Typed model might be
 * unsound." WP_UNSOUND_ENCODING keys on "might be unsound", so it fires on 34
 * only, and the absence of the warning on older versions is no evidence.
 */

struct S {
    signed int f : 3;
};

/*@ requires \valid(s) && 0 <= v <= 7;
    assigns s->f;
    ensures s->f == v;
 */
void set(struct S *s, int v)
{
    s->f = v;
}
