# Container builds

Build contexts and Dockerfiles for the services in `services/`.

Images are built in CI, signed by digest, and admitted only if that signature and the accompanying
attestations verify.

Runtime dependencies are packaged separately from application binaries. `envoy-runtime` retains
Envoy 1.36.10 and updates its pinned OpenSSL packages. `postgres-runtime` uses PostgreSQL 16.15 and
rebuilds the same upstream gosu source with the patched Go toolchain. `proxy-runtime` retains the
upstream Istio 1.31.5 binaries and keeps the APT packages pinned; selecting it for a workload does not update its control plane.

The proxy's `vex.json` attributes nine alerts to their actual fixed release: four historical ones and
the five of the security bulletin that 1.31.5 answers, whose fixes reached the main branch after the
release was cut. It matches only the exact upstream Go module pseudo-version for release 1.31.5, not
all Istio versions or any image directory. The source revision matches the upstream release tag and
`pilot-agent version`.
Each statement links the upstream fixed-version advisory. CI displays suppressed findings; other
HIGH/CRITICAL findings still fail. These are packaging-project statements, not upstream signatures.

`trace-echo/` builds the observability proof's instrumented echo (`tools/trace-echo`), which is never
part of a zone; it is built, scanned and signed with the others.
