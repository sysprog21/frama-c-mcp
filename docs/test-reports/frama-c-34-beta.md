# Frama-C 34.0 beta qualification

Selenium beta uses namespaced AST handles and a different Eva
partition-history request. The adapter keeps each native handle intact,
including when it converts a function declaration to the marker WP
accepts. The declaration list uses the kernel's `declAttributes` table.
The loop annotation regression obtains its statement ID from ast-utils.

| Lane | Toolchain | Observed result |
| --- | --- | --- |
| Baseline | Frama-C 33.0 (Arsenic), OCaml 5.2.1, Alt-Ergo 2.6.3 | Plug-in build and regression suite pass |
| Plug-in floor | Frama-C 32.1 (Germanium), OCaml 4.14.2 | Plug-in build and socket launch pass. Full Eva and WP request compatibility remains open |
| Candidate | Frama-C 34.0~beta (Selenium), OCaml 5.3.0, Alt-Ergo 2.6.3 | Plug-in build, installation and plug-in regression suite pass |

On the beta, the first build failed on the change from paired locations to
abstract `Fileloc.t`. The compatibility changes handle this source API
difference, the move of C type helpers to `Ast_types.C` and the move of
`Printer_tag` to the server library.

## Initial qualification

- `self_check` launched the beta socket and found 74 of 76 required requests.
  It reported `kernel.ast.getDeclarations` and
  `kernel.parameters.getEvaPartitionHistory` missing. The
  `frama_c.supported` field reports the minimum-version comparison.
- Socket WP rejected `code:#F28` where the earlier conversion expected a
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

## Socket compatibility follow-up

`self_check` probes declaration reload and fetch, and accepts the
registered Eva partition getter. Selenium answered all 78 required
operations.
The tool retains the `partition_history` output key. Selenium renames its
getter to `kernel.parameters.getEvaPartitionPath`. The MCP caller response
preserves `rank`, reconstructed from the statement marker on Selenium
because Arsenic defined it as the statement ID.

The plug-in build and regressions passed on Selenium, along with 12
integration, 46 lifecycle, 10 reload, 12 stored-conclusion and 2
transport-recovery tests. All 193 stdio tests that existed when this was
measured passed on Selenium; the stdio target has grown since, and CI runs
all of it on this lane.
The integration suite and five focused stdio cases also passed on 33.0.
Both toolchains passed the abs-int, WP models, tutorial corpus and
SV-COMP gates, including their MCP checks.

The CI matrix adds the exact beta release with OCaml 5.3.0 and keeps
the 33.0 lane. A fresh default opam repository resolved the pins for
Selenium and Alt-Ergo 2.6.3. [Selenium beta opam package](https://opam.ocaml.org/packages/frama-c/frama-c.34.0~beta/)

Five tutorial batch rows have more goals under Selenium. The new goals
are assigns pieces discharged by Qed. The prover version stays at
Alt-Ergo 2.6.3.

| Tutorial fixture | 33.0 | 34.0~beta |
| --- | --- | --- |
| `abs-behaviors.c` | 15/16 | 19/20 |
| `triangle-behaviors.c` | 43/43 | 97/97 |
| `loops.c` | 46/46 | 52/52 |
| `bsearch.c` | 27/27 | 35/35 |
| Modular group | 28/28 | 32/32 |

The modular sandbox follows the same change to 32 goals. In the
bubble-sort fixture, Selenium sometimes returns `UNKNOWN` for an open
termination goal that Arsenic times out on. Both statuses receive
termination advice. Backend failures retain their separate diagnosis.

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
cargo test --locked --release --test test-mcp-stdio -- --test-threads=4
```

The smoke cases are the selected stdio tests in `.ci/frama-c-smoke-tests.sh`.
The proof fixtures are exercised by `check-abs-int-fixtures.sh`,
`check-wp-model-fixtures.sh`, `check-tutorial-corpus.sh` and
`check-svcomp-fixture.sh` in `scripts/`.
