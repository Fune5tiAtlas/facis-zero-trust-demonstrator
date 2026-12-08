#!/usr/bin/env bash
# Builds a static attestation-provision from the worktree (Go runs in Docker, -p 2) into a temp dir.
set -euo pipefail
root=${EVAL_ROOT:-$PWD}
bin=$(mktemp -d "${TMPDIR:-/tmp}/eval-bin.XXXXXX")
cache=${CI_GATES_CACHE:-$HOME/.cache/ci-gates}
mkdir -p "$cache/gomod" "$cache/gobuild-test"
if ! docker run --rm -u "$(id -u):$(id -g)" -v "$root:$root" -w "$root" \
	-v "$cache/gomod:/go/pkg/mod" -v "$cache/gobuild-test:/tmp/gobuild" -v "$bin:/out" \
	-e GOFLAGS=-buildvcs=false -e GOCACHE=/tmp/gobuild -e HOME=/tmp -e CGO_ENABLED=0 \
	golang:1.27.0 go build -p 2 -o /out/attestation-provision ./cmd/attestation-provision >"$bin/build.log" 2>&1; then
	cat "$bin/build.log" >&2
	echo "PROVISION_BIN=" >>"$EVAL_ENV_FILE"
else
	echo "PROVISION_BIN=$bin/attestation-provision" >>"$EVAL_ENV_FILE"
fi
echo "EVAL_BIN_DIR=$bin" >>"$EVAL_ENV_FILE"
