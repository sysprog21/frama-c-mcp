/* Harness that also feeds an invalid input: INT_MAX makes x * 2 overflow. */
#include "__fc_builtin.h"
int scale(int x);
int main(void)
{
    int v = Frama_C_interval(0, 2147483647);
    return scale(v);
}
