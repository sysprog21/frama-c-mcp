#!/usr/bin/env bash

# The matrix value is a supported one, checked before ten minutes of opam
# install rather than after, and so is the OCaml it is paired with.
# Usage: check-frama-c-matrix-version.sh <frama-c-version> [<ocaml-version>]

set -eu

version=${1:?expected a Frama-C version}
ocaml=${2:-}

case "$version" in
    33.0 | 34.0~beta) ;;
    *)
        echo "Unsupported Frama-C CI version: $version" >&2
        echo "Supported smoke-test versions are 33.0 and 34.0~beta." >&2
        exit 1
        ;;
esac

# The 33.0 baseline uses 4.14.2 and Selenium beta was qualified on 5.3.0.
# Check the pairs so a matrix edit keeps each measured compiler and cache.
# Skipped when no compiler is passed, for local runs of the version check.
[[ -z "$ocaml" ]] && exit 0
case "$version:$ocaml" in
    33.0:4.14.2 | 34.0~beta:5.3.0) ;;
    *)
        echo "Frama-C $version is not paired with OCaml $ocaml in CI" >&2
        echo "Expected 33.0 with 4.14.2 and 34.0~beta with 5.3.0." >&2
        exit 1
        ;;
esac
