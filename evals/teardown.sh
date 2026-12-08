#!/usr/bin/env bash
# Removes what setup.sh built (the copy of HEAD, the test binaries, the logs).
d=$(sed -n 's/^EVAL_BUILD_DIR=//p' "${EVAL_ENV_FILE:-/dev/null}" 2>/dev/null | head -1)
[ -n "$d" ] && { chmod -R u+w "$d" 2>/dev/null; rm -rf "$d"; }
exit 0
