/*
 * The separated control for memory-model-hypothesis.c.
 *
 * "two" assumes the same \separated(p, &g), and "main" passes the address of a
 * distinct local, so the call-site obligation WP adds under
 * -wp-check-memory-model is true and proves. WP still prints the hypothesis
 * for "two": the call-site goal discharges the call, not the callee's entry
 * assumption.
 */

int g;

/*@ requires \valid(p);
    assigns g, *p;
    ensures g == 1 && *p == 2;
 */
void two(int *p)
{
    g = 1;
    *p = 2;
}

/*@ assigns g;
    ensures g == 1;
 */
int main(void)
{
    int local;
    two(&local);
    return 0;
}
