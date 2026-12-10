# Scoped Eva and WP report prototype

The MCP `check` tool reports independent Eva alarms and modular WP evidence.
The WP socket call resets Eva entry-point settings and uses
`-rte-no-use-eva-results` to keep the WP obligation set independent of the
inputs Eva reached. It does not offer a combined harness-scoped verdict.

The prototype runs RTE, Eva, and WP in one isolated batch process. It takes
one property snapshot after Eva and another after WP. Keeping RTE and Eva
in separate command groups creates guards before Eva can settle them.
The WP command group switches the export to a new file and restores the
default entry-point setting. A changed entry point can clear Eva results
from the second snapshot. The report scopes rows to the explicit C inputs and records
entry point, observed reachability, switches, assumptions and unresolved
properties. Read the harness source for the exact input domain.

Run the comparison on Frama-C 33.0 with Alt-Ergo 2.6.3 and Python 3:

```sh
scripts/check-eva-wp-report.sh
```

| Mode | Instances of `scale` considered | Signed overflow of `x * 2` |
| --- | --- | --- |
| Valid harness | Integers from 0 through 1,000 | Valid after Eva |
| Invalid harness | Integers from 0 through 2,147,483,647 | Upper bound unresolved after WP |
| Modular WP | All inputs to `scale` | Upper and lower bounds unresolved |

The two harnesses leave `unused` unreachable. Its dead status is reported
separately. The modular run retains both overflow obligations, even though the
valid harness can discharge both for its own calls. A Valid harness result
covers the declared input source and selected model.

The CSV gives consolidated property status and lacks an emitter column.
The JSON keeps the raw `after_eva` and `after_wp` values. Its `status` also
accounts for evidence from the Eva snapshot, so a property proved by Eva
stays Valid when WP leaves it unknown. Invalid or inconsistent evidence
in either snapshot remains unresolved. Ambiguous matches keep the raw
observations as separate rows, so the counts can include multiple rows
for the same location and predicate. Attribution indicates when the status
became Valid in the observed sequence.
Header and libc properties are outside the report scope. Frama-C's Eva
progress text supplies the observed function list. Keep modular `check` and
its assumptions separate when making library-wide claims.

The local regression compares specific overflow properties. Its unresolved
results can include timeouts. The report records the WP timeout and solver
options beside the evidence.
