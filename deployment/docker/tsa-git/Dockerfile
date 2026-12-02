# git daemon for the TSA policy service's start-up clone (deployment/helm/tsa-policy): the TSA's
# in-memory storage must clone a Git repository before it serves; the chart serves it an empty
# bootstrap repository on loopback, so no policy is active until a verified bundle is imported.
FROM docker.io/library/alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# OpenSSL raised over the base image's 3.5.9-r0 (CVE-2026-124709, fixed in 3.5.9-r2; Alpine
# keeps only the newest build, now 3.5.10-r0).
RUN apk add --no-cache git-daemon=2.49.1-r0 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0
USER 65532:65532
ENTRYPOINT ["git"]
