typedef int (*operation)(int);

struct dispatch {
    operation callback;
};

/*@ requires \valid_read(table);
    assigns \nothing;
 */
operation load_callback(const struct dispatch *table)
{
    return table->callback;
}
