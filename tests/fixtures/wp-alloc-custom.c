/*
 * Explicit custom allocates/frees clauses on a body-less allocator pair.
 *
 * Frama-C 33.0 runs this with no warning and no obligation for either clause
 * (6 of 6 proved): they are silently dropped, and only the property table
 * lists them, as kind "allocates". 32.1 also proves 6 of 6 without an allocation warning.
 * Frama-C 34.0 beta prints "Unsupported allocates/frees clause."
 */

/*@ allocates \result;
    assigns \result \from size;
 */
void *my_alloc(unsigned long size);

/*@ frees p;
    assigns \nothing;
 */
void my_free(void *p);

/*@ assigns \nothing; */
void use(void)
{
    void *q = my_alloc(8);
    my_free(q);
}
