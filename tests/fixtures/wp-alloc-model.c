/*
 * malloc and free under WP's Typed model, specified with the allocation
 * predicates \freeable, \allocable and \fresh.
 *
 * Frama-C 33.0 prints "Allocation, initialization and danglingness not yet
 * implemented" for these predicates (32.1 is reported to as well; not run
 * here). 34.0 beta prints it too, and also "Unsupported allocates/frees
 * clause" and "Unsupported frees/allocates clause (skipped)" for the clauses.
 */
#include <stdlib.h>

/*@ allocates \result;
    assigns \result \from size;
    ensures \result == \null || \fresh(\result, size);
 */
void *mk(size_t size)
{
    return malloc(size);
}

/*@ requires p == \null || \freeable(p);
    frees p;
    assigns \nothing;
 */
void rm(void *p)
{
    free(p);
}

/*@ requires \allocable(p);
    assigns \nothing;
 */
void probe(void *p) {}
