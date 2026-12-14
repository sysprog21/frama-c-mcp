# Length-prefixed parser example

`lv-parser.c` parses untrusted input: records of one length byte `L` followed by
`L` payload bytes. `L == 0` is malformed, and so is a record that claims more
bytes than are left. `lv_next` reads one record and `lv_scan` walks a window of
them, returning how many records it found and how many payload bytes they hold.

It demonstrates, in about 150 lines:

- a contract for `lv_next` that decides success, not only safety: `success`
  forces `0` for a complete nonempty record (`1 <= buf[0] <= len - 1`), `exact`
  ties `*plen` to `buf[0]` (`*eaten == 1 + buf[0]`), and `empty`, `zero` and
  `cut` force `-1` for NULL or empty input, a zero length, and truncation.
  Without `success` and `exact`, `return -1;` with any payload meets the spec;
- a genuinely nullable pointer, tested by the body, with the NULL case stated;
- `(base, off, len)` addressing, rebased only after the NULL and empty tests;
- a guarded unsigned subtraction, `len - 1 < l`, reached only when `len >= 1`;
- loop termination from `progress` (`2 <= *eaten <= len`) in the callee;
- a functional postcondition, `*count + *payload == len`, backed by the loop
  invariant `n + p + remain == len`;
- one provable positive case for `lv_scan`: a buffer that is exactly one record
  (`len == 1 + base[off]`) returns `0` with `*count == 1` and
  `*payload == base[off]` (`single`, via the loop invariants `start` and
  `single`).

The patterns are adapted from acsl-skills `acsl-spec/references/parsers.md` and
`loops.md`. The code is original.

## What is proved and what is only run

`lv_scan` does not state success for records in general, nor failure on a zero
or truncated record. `single` covers one record only. The rest is exercised by
`main`, a harness that runs six inputs and is branch-free so that smoke tests
do not report its failure branches as dead:

| Property | Evidence |
| --- | --- |
| `lv_next` success, payload, `-1` cases | proved (`success`, `exact`, `empty`, `zero`, `cut`) |
| `lv_scan` totals, NULL, empty window | proved (`total`, `null`, `empty`) |
| `lv_scan` on exactly one record | proved (`single`) |
| `lv_scan` on two records: 2 records, 3 bytes | harness only |
| `lv_scan` on a rebased window (`off != 0`) | harness only |
| `lv_scan` returns `-1` on a zero or truncated record | harness only |

`main` exercises six concrete inputs. Compile and run the harness to check
their results:

```sh
cc -std=c11 lv-parser.c -o parser-harness
./parser-harness
```

The harness exits successfully. Its WP obligations cover the guards and
call preconditions. The checks on the six expected results come from the
harness execution.

## Commands

Frama-C 33.0, Alt-Ergo 2.6.3, from this directory:

```sh
frama-c -wp -wp-rte -wp-prover alt-ergo -wp-cache none -wp-timeout 5 lv-parser.c
frama-c -wp -wp-rte -warn-unsigned-overflow -wp-prover alt-ergo -wp-cache none -wp-timeout 5 lv-parser.c
frama-c -wp -wp-smoke-tests -wp-rte -wp-prover alt-ergo -wp-cache none -wp-timeout 5 lv-parser.c
```

Measured: `151 / 151`, `158 / 158`, and `180 / 180` with `Smoke Tests: 29 / 29`.
Running `frama-c-mcp --frama-c frama-c check --smoke lv-parser.c` from this
directory, with no earlier Frama-C state, discharged all 123 WP goals and passed all 29
smoke tests. MCP reports the socket goal table. The batch commands above
also count obligations settled during goal generation.

## Eva coverage

The same MCP run returned `incomplete` with one `ALARM_NOT_VALID` for
`unsigned_overflow: 0 <= remain - eaten` in the `lv_scan` loop. Eva loses the
relation between `remain` and `eaten` when it merges loop iterations, and an
`assert 2 <= eaten <= remain` did not recover it. WP proves the same obligation.
`loop unroll` would close it for Eva but is not usable: Frama-C 33.0 prints the
clause after `loop variant` and refuses to parse its own output, which breaks
`check`'s smoke and memory-model probes (`SMOKE_TEST_UNCHECKED`,
`WP_MEMORY_MODEL_UNCHECKED`). The WP result establishes the loop guard under its contract and
invariants.
The combined check continues to report the unresolved Eva alarm.

## Semantic mutants

Each is one line changed in `lv-parser.c`, run with the first command above.

| Change | Result |
| --- | --- |
| `p += plen;` to `p += eaten;` in `lv_scan` | `150 / 151`: `typed_lv_scan_loop_invariant_total_preserved` times out; every RTE goal stays valid, so an RTE-only spec would pass |
| `if (len - 1 < l)` to `if (len < l)` in `lv_next` | `149 / 151`: `typed_lv_next_ensures_progress` and `ensures_cut` time out |
| `if (buf == 0 \|\| len == 0)` to `if (buf == 0)` in `lv_next` | `147 / 150`: `typed_lv_next_assert_rte_mem_access`, `ensures_empty` and `ensures_progress` time out |

The fixed file is `151 / 151`. The mutants are made by hand from the fixed
file and are not checked in. The results in the table come from plain `frama-c -wp`.
