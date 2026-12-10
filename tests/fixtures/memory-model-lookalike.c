/* A user-written behavior named like the memory model's, so its call-site
 * goal has the model's property id with no hypothesis warning behind it. */
int g;
/*@ behavior wp_typed_nocast:
      requires \valid(p) && p != &g;
    assigns *p; */
void two(int *p)
{
    *p = 2;
}
/*@ assigns g; */
void caller(void)
{
    two(&g);
}

/*@ requires \valid(p);
    assigns g, *p;
    ensures g == 1 && *p == 2;
    behavior wp_typed_nocast:
      requires p == p;
 */
void two_with_assumption(int *p)
{
    g = 1;
    *p = 2;
}

/*@ assigns g;
    ensures g == 1;
 */
void caller_with_collision(void)
{
    two_with_assumption(&g);
}
