/* Harness: input domain restricted to values scale() is meant to see. */
#include "__fc_builtin.h"
int scale(int x);
int main(void)
{
    int v = Frama_C_interval(0, 1000);
    return scale(v);
}
