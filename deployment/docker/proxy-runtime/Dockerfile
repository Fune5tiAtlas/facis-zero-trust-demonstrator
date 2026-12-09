# Istio 1.31.5: upstream security-patched sidecar and validation binaries. The APT packages stay pinned at the
# distribution's security update, which this release's base already carries; glibc and D-Bus are pinned at the
# security updates published after it (CVE-2026-136270, CVE-2026-143951).
# Use only with a compatible control plane; this does not upgrade a mesh installation.
FROM docker.io/istio/proxyv2@sha256:3a859d99ee5716a74a858769ea458c8324fa4f4b284ed34dacb4ea57393edeef
RUN apt-get update \
 && apt-get install -y --no-install-recommends apt=2.8.4ubuntu0.1 libapt-pkg6.0t64=2.8.4ubuntu0.1 \
    libc6=2.39-0ubuntu8.13 libc-bin=2.39-0ubuntu8.13 libdbus-1-3=1.14.10-4ubuntu4.2 \
 && rm -rf /var/lib/apt/lists/*
