# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# pqvolt-signer: signs attested release APKs (see README.md).
# Build from this folder:  docker compose build
# Local test build with a self-built pqvolt (no release pin needed):
#   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o deploy/signer/local/pqvolt ./cmd/pqvolt
#   docker build --platform linux/amd64 --build-arg PQVOLT_SOURCE=local -t pqvolt-signer:test deploy/signer
#
# linux/amd64 only: Google ships the Linux build-tools (zipalign) for x86_64 only.
# On the Apple-silicon Mac it runs under Docker Desktop's amd64 emulation.

# eclipse-temurin:21-jre-noble (Temurin 21.0.13.1+2, Ubuntu 24.04), index digest
# as of 2026-12-05. Update: docker buildx imagetools inspect eclipse-temurin:21-jre-noble
ARG BASE=eclipse-temurin:21-jre-noble@sha256:d8c4be3c3bfbb003cf84ce7ad32dd73533cee8f21bd8a0a1f9a38eaddcdfd443
# release = download the pinned pqvolt from versions.env; local = COPY local/pqvolt
ARG PQVOLT_SOURCE=release

FROM ${BASE} AS fetch
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
WORKDIR /fetch
COPY versions.env .
RUN . ./versions.env \
 && apt-get update --snapshot "$APT_SNAPSHOT" \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --snapshot "$APT_SNAPSHOT" unzip \
 && curl -fsSL --retry 3 -o bt.zip "$BUILD_TOOLS_URL" \
 && echo "$BUILD_TOOLS_SHA256  bt.zip" | sha256sum -c - \
 && curl -fsSL --retry 3 -o gh.tgz "$GH_URL" \
 && echo "$GH_SHA256  gh.tgz" | sha256sum -c - \
 && unzip -q bt.zip "$BUILD_TOOLS_DIR/zipalign" "$BUILD_TOOLS_DIR/apksigner" "$BUILD_TOOLS_DIR/lib/apksigner.jar" \
      "$BUILD_TOOLS_DIR/lib64/libc++.so" "$BUILD_TOOLS_DIR/lib64/libc++.so.1" \
 && mkdir -p /out/build-tools/lib /out/build-tools/lib64 /out/bin \
 && cp "$BUILD_TOOLS_DIR/zipalign" "$BUILD_TOOLS_DIR/apksigner" /out/build-tools/ \
 && cp "$BUILD_TOOLS_DIR/lib/apksigner.jar" /out/build-tools/lib/ \
 && cp "$BUILD_TOOLS_DIR"/lib64/libc++.so* /out/build-tools/lib64/ \
 && chmod 0755 /out/build-tools/zipalign /out/build-tools/apksigner \
 && tar -xzf gh.tgz \
 && cp gh_*/bin/gh /out/bin/gh

FROM ${BASE} AS pqvolt-release
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
COPY versions.env /tmp/versions.env
RUN . /tmp/versions.env \
 && if [[ "$PQVOLT_SHA256" == PLACEHOLDER* || ! "$PQVOLT_SHA256" =~ ^[0-9a-f]{64}$ ]]; then \
      echo "ERROR: deploy/signer/versions.env still has the pqvolt placeholder." >&2; \
      echo "Fill PQVOLT_URL and PQVOLT_SHA256 with the rc2 release asset (see README.md, step 1)," >&2; \
      echo "or build with --build-arg PQVOLT_SOURCE=local for a local test binary." >&2; \
      exit 1; \
    fi \
 && curl -fsSL --retry 3 -o /pqvolt "$PQVOLT_URL" \
 && echo "$PQVOLT_SHA256  /pqvolt" | sha256sum -c - \
 && chmod 0755 /pqvolt

FROM ${BASE} AS pqvolt-local
COPY --chmod=0755 local/pqvolt /pqvolt

FROM pqvolt-${PQVOLT_SOURCE} AS pqvolt

FROM ${BASE}
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
COPY versions.env /tmp/versions.env
RUN . /tmp/versions.env \
 && apt-get update --snapshot "$APT_SNAPSHOT" \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --snapshot "$APT_SNAPSHOT" \
      git openssh-client jq util-linux unzip \
 && rm -rf /var/lib/apt/lists/* /tmp/versions.env \
 && groupadd --system --gid 10001 signer \
 && useradd --system --uid 10001 --gid 10001 --home-dir /work/home --no-create-home --shell /usr/sbin/nologin signer \
 && mkdir -p /data /work \
 && chown signer:signer /data \
 && chmod 0700 /data
COPY --from=fetch /out/build-tools /opt/build-tools
COPY --from=fetch /out/bin/gh /usr/local/bin/gh
COPY --from=pqvolt /pqvolt /usr/local/bin/pqvolt
COPY signer.conf known_hosts /etc/signer/
COPY --chmod=0755 bin/ /opt/signer/bin/

ENV PATH=/opt/signer/bin:/opt/build-tools:/usr/local/bin:/opt/java/openjdk/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    SIGNER_CONF=/etc/signer/signer.conf \
    NVOLT_CONFIG=/data/nvolt \
    STATE_DIR=/data/state \
    WORK_DIR=/work \
    HOME=/work/home \
    TMPDIR=/work/tmp \
    XDG_CONFIG_HOME=/work/home/.config \
    XDG_CACHE_HOME=/work/home/.cache \
    XDG_STATE_HOME=/work/home/.local/state \
    GH_CONFIG_DIR=/work/home/.config/gh \
    GH_NO_UPDATE_NOTIFIER=1 \
    GH_PROMPT_DISABLED=1 \
    GH_SPINNER_DISABLED=1 \
    NO_COLOR=1 \
    GIT_SSH_COMMAND="ssh -i /data/ssh/id_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=/etc/signer/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes"

USER 10001:10001
# tmpfs, never contains a .nvolt/: pqvolt always uses the org vault in $NVOLT_CONFIG.
WORKDIR /work
VOLUME ["/data"]
HEALTHCHECK --interval=1m --timeout=10s --start-period=15m --retries=3 CMD ["/opt/signer/bin/healthcheck.sh"]
ENTRYPOINT ["/opt/signer/bin/entrypoint.sh"]
CMD ["signer.sh", "--listen"]
