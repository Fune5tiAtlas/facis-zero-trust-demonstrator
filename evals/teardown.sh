#!/usr/bin/env bash
# Removes what setup.sh built.
d=$(sed -n 's/^EVAL_BUILD_DIR=//p' "${EVAL_ENV_FILE:-/dev/null}" 2>/dev/null | head -1)
[ -n "$d" ] && rm -rf "$d"
exit 0
