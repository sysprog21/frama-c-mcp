# Typed WP bit-field encoding by release

On Frama-C 32.1 (Germanium) and 33.0 (Arsenic), Typed WP proved the
postconditions of two scoped stores. The native control falsifies both
postconditions on x86-64 with GCC 14.2. The signed store is
implementation-defined for these inputs. The unsigned store reduces
the value modulo 8.
Frama-C 34.0 beta (Selenium) also proved them and emitted
`wp:unsupported:bitfield`. The fixture is
`tests/fixtures/wp-bitfield-scoped.c`. It extends the earlier
[signed bit-field fixture](../../tests/fixtures/wp-bitfield.c) with
explicit scope, signed and unsigned cases, and two controls.

| WP scope | Field accessed | Native x86-64 GCC 14.2 result | 32.1 and 33.0 | 34.0 beta |
| --- | --- | --- | --- | --- |
| `set_signed` | Signed int, 3 bits | Stores `value - 8` for 4–7 | 4/4, silent | 4/4, warned |
| `set_unsigned` | Unsigned int, 3 bits | Stores `value - 8` for 8–15 | 4/4, silent | 4/4, warned |
| `set_full` | Signed int, 32 bits | Stores `value` | 4/4, silent | 4/4, warned |
| `set_other` | Ordinary int in the same struct | Stores `value` | 4/4, silent | 4/4, silent |

All cells show WP's total proved count. Each run counts termination and
unreachability and schedules two Qed goals, the postcondition and the
assigns goal. A separate `-wp-print` run on 33.0 showed the narrow
postconditions reducing to `true`. The `Missing RTE guards` warning is
expected with these commands. “Silent” in the table refers to bit-field
diagnostics.

Recorded output includes
[32.1](../../tests/fixtures/wp-diagnostics/bitfield-scoped.32.1.txt),
[33.0](../../tests/fixtures/wp-diagnostics/bitfield-scoped.33.0.txt), and
[34.0 beta](../../tests/fixtures/wp-diagnostics/bitfield-scoped.34.0-beta.txt).
The beta came from the opam source archive
`frama-c-34.0-beta-Selenium.tar.gz` with SHA-256
`ab9e089c0eee91fb861ca54bbb2f2171775fcbf1afffa6a0bc8cf5e16c7a4fed`.

## Available structural evidence

The ast-utils F-CIL export retained declared widths of 3, 3, 32 and
null on all three releases. It emitted a field offset in each function
body (`CilEfield`) and in each contract that accesses the field
(`ATfield`). The recorded summaries join those offsets to the field
widths. Comparing the width with the underlying type size identifies
both narrow accesses. `set_full` has a width equal to the type size.
`set_other` only accesses an ordinary field, even though the enclosing
struct declares narrow fields.

In the measured Selenium source, `plugins/wp/src/MemTyped.ml` calls
the helper in `MemMemory.ml` on each field access. That helper tests for
the presence of a CIL bit width. The log shows a warning at the store
and at the `assigns` and `ensures` terms for each bit-field, including
the full-width control. The existing message classifier can therefore
report `WP_UNSOUND_ENCODING` on the full-width control, whose equality
held natively for every tested input.

The fixture covers direct accesses and direct contract terms. An audit
that uses this evidence as a proof gate would also need the relevant
logic definitions, direct callees' contracts and explicit coverage
information for unresolved callees. For an isolated batch proof it must
inspect the program loaded by that proof. Until those scopes are
accounted for, an empty access list gives no evidence about what lies
outside the scan.

## Reproduce

Run in the repository root with the Frama-C binary for each release on
`PATH`.

```sh
frama-c -version
for function in set_signed set_unsigned set_full set_other; do
    frama-c tests/fixtures/wp-bitfield-scoped.c -wp -wp-fct "$function" \
        -wp-model Typed -wp-prover qed -wp-cache none
done
```

To inspect the structural evidence, export the same fixture using the
matching ast-utils plug-in. For each `composites[].cc_fields[]` row, the
third element is the declared width or null. Resolve field and function
identifiers through `ident_names`. Read `CilEfield` in
`cil_fn_body` and `ATfield` in `cil_fn_contract`.

```sh
frama-c -load-module ast_utils_plugin tests/fixtures/wp-bitfield-scoped.c \
    -ast-utils-export /tmp/wp-bitfield-scoped.json
```

On x86-64 with GCC 14.2, the native controls exercise every permitted
input. The executable exits silently with status 0.

```sh
out=$(mktemp -d)
gcc -std=c11 -Wall -Wextra -DNATIVE_CONTROL \
    tests/fixtures/wp-bitfield-scoped.c -o "$out/native"
"$out/native"
```
