/* Library under test for the scoped Eva-then-WP report prototype.
 * scale() has no precondition: its signed overflow is the measured property.
 * unused() is not reachable from either harness. */
int scale(int x)
{
    return x * 2;
}

int unused(int y)
{
    return y + 1;
}
