#!/usr/bin/env bash
# Runs the internal/atls test package once in Docker (Go is not on the host)
# and exposes the verbose log to the checks as ATLS_LOG.
set -u
case "$0" in */*) ;; esac
LOG="${EVAL_LOG_DIR:-${TMPDIR:-/tmp}}/atls-tests-$$.log"
CACHE="${GODOCKER_CACHE:-$HOME/.cache/godocker}"
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && git rev-parse --show-toplevel)"
sudo -n docker run --rm -u 0 --cpus 2 -v /home/ubuntu/BSLL/FACIS:/home/ubuntu/BSLL/FACIS \
  -v "$CACHE/mod":/go/pkg/mod -v "$CACHE/build":/root/.cache/go-build -v "$CACHE/bin":/go/bin \
  -w "$ROOT" -e GOFLAGS=-buildvcs=false \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  golang:1.27.0 go test -p 2 -count=1 -v -timeout 20m ./internal/atls/ >"$LOG" 2>&1
echo "go test exit: $?" >>"$LOG"
sudo -n chown -R ubuntu:ubuntu "$ROOT" "$CACHE" 2>/dev/null
echo "ATLS_LOG=$LOG" >>"$EVAL_ENV_FILE"
echo "uptime: $(uptime)" >>"$LOG"
exit 0
