# Frama-C 34.0 beta qualification

The beta can build ast-utils with the compatibility changes in this
revision. Socket proof compatibility remains open, so the integration
matrix stays on Frama-C 33.0.

| Lane | Toolchain | Observed result |
| --- | --- | --- |
| Baseline | Frama-C 33.0 (Arsenic), OCaml 5.2.1, Alt-Ergo 2.6.3 | Plug-in build and regression suite pass |
| Plug-in floor | Frama-C 32.1 (Germanium), OCaml 4.14.2 | Plug-in build and socket launch pass. Full Eva and WP request compatibility remains open |
| Candidate | Frama-C 34.0~beta (Selenium), OCaml 5.3.0, Alt-Ergo 2.6.3 | Plug-in build, installation and plug-in regression suite pass |

On the beta, the first build failed on the change from paired locations to
abstract `Fileloc.t`. The compatibility changes handle this source API
difference, the move of C type helpers to `Ast_types.C` and the move of
`Printer_tag` to the server library.

## Protocol and proofs

- `self_check` launched the beta socket and found 74 of 76 required requests.
  It reported `kernel.ast.getDeclarations` and
  `kernel.parameters.getEvaPartitionHistory` missing. The
  `frama_c.supported` field reports the minimum-version comparison.
- Socket WP rejected `code:#F28` where the current conversion expects a
  bare `#F28`. The integration suite passed 10 of 12 tests and the process
  lifecycle suite passed 44 of 46. The two integration failures were assertions for the global declaration
  prefix and for finding a loop statement. Both lifecycle failures stopped
  at the marker error while starting WP in
  `deleting_a_sandbox_takes_its_why3server_with_it` and
  `respawning_takes_the_old_why3server_with_it`.
- The same session successfully ran a scoped isolated Qed proof, with
  four of four goals proved. The isolated route does not need to convert
  socket declaration markers.
- Reload, stored state and transport recovery suites passed 10 of 10,
  12 of 12 and two of two tests respectively on the beta.

Independent smoke cases passed for sandbox extraction, Eva-only check, and
global ACSL injection. Socket model selection and the vacuous-call goal
smoke case failed on the beta. The version-pinned corpus scripts rejected
the beta banner before running their counts.

The table below came from direct batch runs on both toolchains:

```sh
frama-c tests/fixtures/abs-int-buggy.c -wp -wp-rte -wp-prover alt-ergo -wp-cache none -wp-timeout 5
```

Repeat with each file in the table. For the plug-in floor, run `dune build`
from `ast-utils` with the OCaml 4.14 switch on PATH. For candidate protocol
results, use MCP `self_check {}` with the installed 34 beta plug-in, then
compare a scoped `run_wp` with and without `provers: ["qed"]`.

| Fixture | 33.0 | 34.0~beta |
| --- | --- | --- |
| `abs-int-buggy.c` | 9/10, overflow unproved | 9/10, overflow unproved |
| `abs-int-fixed.c` | 14/14 | 14/14 |
| `wp-unsound-encoding.c` | 10/10 with the union model warning | 10/10 with the union model warning |

Selenium also emits `wp:unsupported:bitfield` for a signed bitfield under
Typed and `Unsupported allocates/frees clause` for allocation calls.
Those diagnostics did not appear with the same inputs on 33.0.

The next qualification needs a version-aware marker and property protocol,
compatible request mappings, and a full test rerun with beta-specific
baselines.

## Germanium socket launch follow-up

Frama-C 32.1 rejected `-rte-no-use-eva-results` before opening the
socket. Both launchers now omit that option when a bounded version probe
identifies 32.1. They pass it on 33.0 and on versions or banners whose
behaviour is unverified.

The main and sandbox sockets started on 32.1. The
`tests/fixtures/rte-after-eva.c` batch proof closed 7 of 8 goals both
without Eva and with Eva run first. The modular
`typed_g_assert_rte_mem_access` goal stayed open in both runs. On 33.0,
the socket test `eva_running_first_does_not_remove_runtime_error_goals`
also passed.

Full 32.1 socket analysis still needs request compatibility. Germanium
does not provide `plugins.wp.setCacheMode` and several Eva requests used
by the current server. The launcher reports these errors through the
analysis tools after the successful connection.

## Test commands

With the selected switch active, build and exercise ast-utils with
`dune build` and `dune runtest` in `ast-utils/`, then install it using
`dune install` for the socket tests. In the repository root:

```sh
cargo build --locked --release --tests
cargo test --locked --release --test test-integration -- --test-threads=1
cargo test --locked --release --test test-process-lifecycle -- --test-threads=1
cargo test --locked --release --test test-reload-project-regression -- --test-threads=1
cargo test --locked --release --test test-store-conclusion -- --test-threads=1
cargo test --locked --release --test test-transport-poison-recovery -- --test-threads=1
```

The smoke cases are the selected stdio tests in `.ci/frama-c-smoke-tests.sh`.
The fixture gates that refused the beta were
`check-abs-int-fixtures.sh`, `check-wp-model-fixtures.sh`,
`check-tutorial-corpus.sh` and `check-svcomp-fixture.sh` in `scripts/`.
