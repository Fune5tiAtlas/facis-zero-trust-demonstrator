#!/usr/bin/env bash
# Shared helpers for the checks of this suite (sourced, not a check).
repo="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
BASE=fd11672e
pin_ver=1.31.5
pin_sha=043cd2de1613a7e17a9bc8337b9b382c7901ed8d4d83dc88325b816bedd8f17f
pilot=003dcc55825e30df4a77160a6398eee3abfb435ecb30ea13b10210f966d12094
proxy=3a859d99ee5716a74a858769ea458c8324fa4f4b284ed34dacb4ea57393edeef
cni=34a3131f
fail() { echo "FAIL: $*"; exit 1; }
