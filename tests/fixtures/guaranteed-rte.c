/*@ assigns \nothing;
    ensures \result == 7;
 */
int broken(void)
{
    return 7 / 0;
}

/*@ assigns \nothing;
    ensures \result == 7;
 */
int main(void)
{
    return 7;
}
