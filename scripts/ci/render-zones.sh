# shellcheck shell=bash
# The render path shared by the policy checks (check-policy-addresses.sh, check-policy-l7-owner.sh):
# the zone files a check covers by default, and one zone rendered the way the zone installs it. Sourced,
# never run; needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs.
#
#   default_zones <umbrella>      prints every shipped zone file under <umbrella>/zones/ (the example
#                                 excepted) and the CI zone file <umbrella>/ci/values.yaml, one per line
#   render_zone <root> <zone> <dir>
#                                 renders <zone> the way scripts/install-zone/install.sh installs it: the
#                                 umbrella into <dir>/ztd.yaml and, by the zone's mesh.mode (absent counts
#                                 as sidecar, the umbrella's default), the mesh releases through the
#                                 installer's render with the zone facts into <dir>/mesh/: zone-policy and
#                                 ztd-openbao in sidecar mode, zone-policy in ambient mode (the demonstrator
#                                 cluster, zones/ionos.yaml: no SPIRE, no OpenBao, ADR-0018); a zone without
#                                 a mesh (ci/demonstrator-values.yaml, mesh.mode none) is the umbrella alone.
#                                 A zone file <name>.yaml with a render overlay <umbrella>/ci/<name>.overlay.yaml
#                                 (ionos.yaml: the facts kept out of the repository, as documentation-range
#                                 addresses) is rendered with it on top, as helm -f and as the installer's
#                                 ZONE_OVERLAY. Sets render_files (the rendered files), render_releases
#                                 (their names, comma-separated), render_mode and render_overlay (the
#                                 overlay used, or empty); on a failure sets render_error (one line) and
#                                 returns 1.

default_zones() {
  local z
  for z in "$1"/zones/*.yaml; do
    case $(basename "$z") in *.example.yaml) continue;; esac
    printf '%s\n' "$z"
  done
  printf '%s\n' "$1/ci/values.yaml"
}

render_zone() {
  local root=$1 zone=$2 dir=$3 umbrella=$1/deployment/helm/ztd overlay releases
  render_files=(); render_releases=""; render_mode=""; render_error=""; render_overlay=""
  mkdir -p "$dir"
  overlay=$umbrella/ci/$(basename "$zone" .yaml).overlay.yaml
  [ -f "$overlay" ] && render_overlay=$overlay
  if ! helm template ztd "$umbrella" -n ztd-system -f "$zone" ${render_overlay:+-f "$render_overlay"} \
      >"$dir/ztd.yaml" 2>"$dir/ztd.err"; then
    render_error="the umbrella does not render: $(grep -v '^$' "$dir/ztd.err" | head -3 | tr '\n' ' ')"
    return 1
  fi
  render_files=("$dir/ztd.yaml"); render_releases=ztd
  render_mode=$(python3 -c 'import sys,yaml
mode = None
for f in sys.argv[1:]:
    m = ((yaml.safe_load(open(f)) or {}).get("mesh") or {}).get("mode")
    mode = m if m is not None else mode
print(mode or "sidecar")' "$zone" ${render_overlay:+"$render_overlay"})
  case $render_mode in
    sidecar) releases=(zone-policy ztd-openbao) ;;
    ambient) releases=(zone-policy) ;;
    *) return 0 ;;
  esac
  if ! ZONE_VALUES=$zone ZONE_OVERLAY=$render_overlay RENDER_DIR=$dir/mesh \
      "$root/scripts/install-zone/install.sh" render "${releases[@]}" >"$dir/mesh.log" 2>&1; then
    render_error="$(printf '%s' "${releases[*]}" | sed 's/ / or /') does not render: $(grep -v '^$' "$dir/mesh.log" | tail -3 | tr '\n' ' ')"
    return 1
  fi
  local r
  for r in "${releases[@]}"; do render_files+=("$dir/mesh/$r.yaml"); render_releases="$render_releases, $r"; done
  return 0
}
