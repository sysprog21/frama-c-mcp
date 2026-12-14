/*
 * p is formed and compared but never read or written. The precondition leaves
 * off unbounded above, so for a large enough off p points outside the ten-element
 * array. No memory access exists to carry an obligation: by default every goal
 * proves and nothing says the pointer was never checked; with
 * -warn-invalid-pointer the pointer_value goal stays open.
 */

/*@ requires \valid_read(base + (0 .. 9));
    requires 0 <= off;
    assigns \nothing;
*/
int g(int *base, int off)
{
    int *p = base + off;
    return p == base;
}
