# The single writer of a framework's TRAIN trust list (scripts/train-writer, D9): the loop, the
# reconciler with the desired-state check and the contract it reads at its repository-relative path,
# the publisher and its template, and the edit tool, on Alpine with the tools the scripts call (bash,
# curl, jq, coreutils for sha256sum, python3). No git: the writer reads commits as archives. Built
# with the repository root as the context:
#
#   docker build --platform linux/amd64 -f deployment/docker/train-writer/Dockerfile .
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache bash curl jq coreutils python3
WORKDIR /app
COPY docs/contracts/train-trust-list.v1.schema.json docs/contracts/measurement-record.v1.schema.json docs/contracts/
COPY scripts/train-trust-list/reconcile.sh scripts/train-trust-list/desired_state.py scripts/train-trust-list/edit.py \
     scripts/train-trust-list/entry.tmpl.json scripts/train-trust-list/
COPY scripts/train-publish/publish.sh scripts/train-publish/entry.tmpl.json scripts/train-publish/
COPY scripts/train-writer/writer.py scripts/train-writer/
USER 65532:65532
ENTRYPOINT ["python3", "/app/scripts/train-writer/writer.py", "run"]
