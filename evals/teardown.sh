#!/usr/bin/env bash
# The binary directory is named in the env file only; remove stale ones of this suite.
for d in "${TMPDIR:-/tmp}"/eval-bin.*; do [ -d "$d" ] && rm -rf "$d"; done
exit 0
