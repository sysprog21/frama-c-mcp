/*@
  assigns \nothing;
  behavior negative:
    assumes x < 0;
    ensures \result == 0;
  behavior nonnegative:
    assumes x >= 0;
    ensures \result == 1;
  complete behaviors;
  disjoint behaviors;
*/
int entry(int x)
{
    return x >= 0;
}

int caller(void)
{
    return entry(2);
}
