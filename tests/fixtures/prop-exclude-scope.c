/*
 * The shape of a scheduler pop: a caller with a termination clause calling a
 * contracted callee, so WP generates, besides the function's own goals, a
 * precondition obligation at the call site and exit-condition goals.
 *
 * run_wp {prop: "-@terminates"} must select the same obligations in a fresh
 * session as after an unfiltered run. The call-site preconditions are
 * properties Frama-C registers lazily, so a selection read off the property
 * table before anything has generated them cannot name them.
 */

/*@ requires 0 <= n <= 100;
    terminates \true;
    assigns \nothing;
    exits \false;
    ensures \result == n;
 */
static int pop_one(int n)
{
    return n;
}

/*@ requires 0 <= n <= 100;
    terminates \true;
    assigns \nothing;
    exits \false;
    ensures \result == n;
 */
int pop(int n)
{
    return pop_one(n);
}
