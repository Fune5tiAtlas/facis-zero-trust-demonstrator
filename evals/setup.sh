#!/usr/bin/env bash
# Builds the connector binary once for the reader checks and records its path in $EVAL_ENV_FILE.
# Go runs on the host when present, else in a golang container (the pinned toolchain of go.mod).
# A build that cannot run leaves CONNECTOR_BIN unset: the checks that need it exit 77.
set -u
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
out=$(mktemp -d)
echo "EVAL_BUILD_DIR=$out" >>"$EVAL_ENV_FILE"
cd "$ROOT" || exit 0
if command -v go >/dev/null 2>&1; then
  CGO_ENABLED=0 go build -o "$out/connector" ./services/connector && echo "CONNECTOR_BIN=$out/connector" >>"$EVAL_ENV_FILE"
elif command -v docker >/dev/null 2>&1; then
  d=docker; docker info >/dev/null 2>&1 || d="sudo -n docker"
  mod=${EVAL_GOMOD_CACHE:-$out/gomod}   # a host module cache only when the caller names one
  mkdir -p "$mod"
  $d run --rm -u "$(id -u):$(id -g)" -v "$ROOT:/src:ro" -v "$out:/out" -v "$mod:/go/pkg/mod" \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false --tmpfs /work:exec,mode=1777 -e GOCACHE=/work/gobuild -e HOME=/work -w /src \
    golang:1.27.0 go build -o /out/connector ./services/connector >"$out/build.log" 2>&1 \
    && echo "CONNECTOR_BIN=$out/connector" >>"$EVAL_ENV_FILE" || { echo "connector build failed:"; tail -5 "$out/build.log"; }
fi
# The reader's timing and refusal tests, run once here and read by the checks (their log is $out/gotest.log)
T_RUN='TestTheReadRunsInTheBackgroundAndNeverOutlivesItsLimit|TestTheLoopReadsAheadAndBacksOff|TestOnlyHTTPSIsFetched|TestTrustTransportIsTLS13Only|TestASilentProxyFailsTheReadAndNothingGoesDirect|TestTransportErrorsAreRecordedWithTheirCause|TestTheThreeFetchesGoThroughTheProxy|TestEveryVerifiedRefreshIsAFullVerification|TestARefreshThatCannotVerifyFullyFailsAndTheListLapsesOnTime|TestTheReadsBeforeAnExpiryAreBounded'
if command -v go >/dev/null 2>&1; then
  go test -count=1 -v -run "$T_RUN" ./services/connector/ >"$out/gotest.log" 2>&1; echo "GOTEST_RC=$?" >>"$EVAL_ENV_FILE"; echo "GOTEST_LOG=$out/gotest.log" >>"$EVAL_ENV_FILE"
elif [ -n "${d:-}" ]; then
  $d run --rm -u "$(id -u):$(id -g)" -v "$ROOT:/src:ro" -v "$mod:/go/pkg/mod" -e GOFLAGS=-buildvcs=false --tmpfs /work:exec,mode=1777 -e GOCACHE=/work/gobuild -e HOME=/work -w /src \
    golang:1.27.0 go test -count=1 -v -run "$T_RUN" ./services/connector/ >"$out/gotest.log" 2>&1; echo "GOTEST_RC=$?" >>"$EVAL_ENV_FILE"; echo "GOTEST_LOG=$out/gotest.log" >>"$EVAL_ENV_FILE"
fi
exit 0
