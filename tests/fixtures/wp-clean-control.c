/*
 * Clean control: no bit-field, no allocation clause, no unsupported feature.
 * The allocation and bit-field diagnostic gates have no findings here.
 */

/*@ requires \valid(p) && 0 <= v <= 7;
    assigns *p;
    ensures *p == v;
 */
void set(int *p, int v)
{
    *p = v;
}
