FROM ferrumedge/ferrum-edge:v1.2.0@sha256:c9bc8fad24a31737db1e265c99f166a2ea313beea39e2bccb1d15ce374af7add AS ferrum-edge

FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
# Override verification needs only Git's built-in local inspection commands.
# Reuse the reviewed builder's Git and its complete ELF dependency closure,
# including its loader, so Bookworm libraries never mix with Trixie's libc.
# No network helpers, templates, package installs, or new image inputs.
# The copied libraries have no dpkg record in the runtime image, so its Trivy
# scan cannot see them. Git, zlib and pcre2 are assessed here by hand. The rest
# only track the builder digest that Dependabot bumps. That includes glibc and
# its loader: Debian lists open Bookworm CVEs for them, and those are not
# assessed one by one. Revisit on every builder bump and whenever
# bookworm-security ships a listed fix.
# - git itself, 1:2.39.5-0+deb12u3: Debian lists CVE-2026-105437, -111760,
#   -113408, -114466, -114467 and -114469 as open in Bookworm, with no fix yet.
#   They need a merge, a clone, `fast-import`/`fast-export` or `apply`, and the
#   CLI runs none of those (its Git calls are listed below).
# - zlib1g: CVE-2026-85091 (DLA-4951-1, fixed in Bookworm
#   1:1.2.13.dfsg-1+deb12u1) is in zlib's gzFile write layer (gz_write, reached
#   through gzwrite/gzprintf). The pinned builder's dpkg metadata lists
#   1:1.2.13.dfsg-1+deb12u1, so it carries the fix. Git 2.39.5 calls no gz*
#   file function either; it compresses only through deflate/inflate streams,
#   so the verdict holds either way.
# - libpcre2-8-0: CVE-2026-103111 (DLA-4816-1, fixed in Bookworm
#   10.42-1+deb12u2) needs an attacker-controlled pattern compiled with JIT
#   (`git grep -P`, `--perl-regexp`). The pinned builder's dpkg metadata
#   lists 10.42-1+deb12u2, so it carries the fix; the verdict holds either way.
# These verdicts hold only while the CLI's Git calls compile no regular
# expression, write no gzFile and stay on these subcommands: fixed `rev-parse`,
# `merge-base`, `ls-tree`, `ls-files` and `hash-object` calls
# (src/policy/override_input.rs, src/state.rs), whose variable operands are
# hex-validated revisions or file paths after `--`.
# tests/unit/git_invocation_tests.rs is a tripwire, not a proof: it pins this
# builder's FROM line (so a digest bump fails until the assessment is redone),
# each process's construction chain and every Git call in src/ as exact text,
# and the hex check on the merge-base operands, and it checks that doctor runs
# exactly the bundled settings auditor and that it runs only `gh`. Its header
# lists what it cannot see and is reviewed by hand: arguments the validator
# launch adds in later statements, spawns hidden behind an alias or macro,
# build.rs (the build host's Git; the image build context excludes .git), and
# code-scanning.yml's fixed CI uses of this Git (`config` and `rev-parse HEAD`
# probes, and the override regression fixtures' `init`, `config`, `add`,
# `commit`, `ls-tree`, `rev-parse`, `status` and `update-index`).
# A new Bookworm advisory against the unchanged libraries would otherwise wait
# for the next builder bump, so the assessment is dated: the daily base image
# pin canary (.github/scripts/check_base_image_pin.py) fails and opens its
# tracking issue once the review-by date passes. Redo the assessment against
# Debian's security tracker before moving the dates, at most 92 days apart.
# Override Git assessment: last reviewed 2026-12-23, review by 2027-03-23.
RUN set -eu; \
    mkdir -p /opt/override-git/lib; \
    cp /usr/bin/git /opt/override-git/git; \
    ldd /usr/bin/git > /tmp/git-libraries; \
    if grep -q 'not found' /tmp/git-libraries; then exit 1; fi; \
    awk '$2 == "=>" && substr($3, 1, 1) == "/" {print $3}' /tmp/git-libraries \
        | xargs -r -I '{}' cp -L '{}' /opt/override-git/lib/; \
    loader=$(awk '$1 ~ /ld-linux/ {print $1}' /tmp/git-libraries); \
    test -n "$loader"; \
    cp -L "$loader" /opt/override-git/loader; \
    /opt/override-git/loader --library-path /opt/override-git/lib \
        /opt/override-git/git --version
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY src/ src/
# `gitforgeops doctor` compiles the settings auditor into the binary
# (`include_str!`) so it never executes a checkout-controlled copy.
COPY .github/scripts/audit_settings.py .github/scripts/audit_settings.py
# Fetch every locked package, dev-dependencies included: code-scanning.yml compiles
# the override regression tests from this stage with `--network none`. Fetch
# downloads checksum-verified sources and runs no build scripts; only the
# release binary reaches the runtime image.
RUN cargo fetch --locked
RUN cargo build --release --locked

# Slim Debian runtime rather than distroless: the image is meant to be run
# directly (`docker run ... gitforgeops plan`) and in contexts that expect a
# usable /bin/sh, and several of its code paths shell out — `validate` execs
# `ferrum-edge`, overrides inspect Git. Trixie matches
# the glibc of the upstream ferrum-edge image so the copied binary links cleanly.
# The pinned base's installed package metadata (var/lib/dpkg/status, both
# architectures) already carries every reviewed security update, so no package
# is installed on top of it: libzstd1 1.5.7+dfsg-1+deb13u1 (CVE-2026-124851),
# login.defs and passwd 1:4.17.5-0+deb13u1 (CVE-2026-135901 and
# CVE-2026-150246), libc6 and libc-bin 2.41-12+deb13u6 (CVE-2026-136270),
# libpcre2-8-0 10.46-1~deb13u3 (CVE-2026-103111), liblzma5 5.8.1-1+deb13u2
# (DSA-6549-1 / GHSA-5qpq-xqfv-j9pg) and zlib1g
# 1:1.3.dfsg+really1.3.1-1+deb13u1 (CVE-2026-27171 and CVE-2026-85091).
# When a later fix is missing from the pinned base, first check whether a newer
# `debian:trixie-slim` digest has it and repin the `FROM`. Only if none does,
# add a builder stage that installs the exact version by the SHA-256 in
# Debian's signed package index. Fetch it from a dated snapshot.debian.org URL:
# deb.debian.org deletes a version once a newer one supersedes it, and the
# build then fails with a 404. Never `apt-get`.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# Keep the release build a function of reviewed digests. `apt-get update` or
# `upgrade` here would execute mutable repository state and make the same
# source commit produce different runtime bytes over time. The digest-pinned
# Rust builder already carries a CA bundle, so copy those reviewed bytes.
# Neither Rust binary links OpenSSL. Remove apt and its otherwise-unused TLS
# stack from the pinned base so a package-manager-only vulnerability cannot
# become part of the runtime image. `dpkg --purge` consumes only bytes already
# present in the reviewed base digest; it performs no network access.
RUN dpkg --purge --force-depends \
    apt \
    libapt-pkg7.0 \
    libssl3t64 \
    openssl-provider-legacy
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /opt/override-git /opt/override-git
# Scope the private loader/library path to Git; the gateway and CLI continue
# to use the runtime's libraries. No safe.directory wildcard or root-only path.
RUN printf '%s\n' '#!/bin/sh' \
    'exec /opt/override-git/loader --library-path /opt/override-git/lib /opt/override-git/git "$@"' \
    > /usr/local/bin/git && chmod 0755 /usr/local/bin/git

# Run unprivileged by default (issue #347). The fixed UID/GID 65532 matches the
# upstream ferrum-edge image's non-root identity. The passwd/group entries are
# appended directly so no account tooling runs; they only give the default
# identity a name. `--user "$(id -u):$(id -g)"` overrides still work without a
# passwd entry: HOME is the world-writable, sticky /tmp (a `--tmpfs /tmp` under
# `--read-only`), and nothing the CLI runs needs a named account.
#
# No `safe.directory` entry is set: Git inspects a bind-mounted checkout only
# when the container runs as the checkout owner's UID, so a foreign-owned
# checkout leaves revision-bound overrides inactive (fail closed). `/repo`
# itself is owned by the default identity so a named volume mounted there
# starts out writable.
RUN printf '%s\n' 'gitforgeops:x:65532:65532:gitforgeops:/tmp:/usr/sbin/nologin' \
        >> /etc/passwd \
    && printf '%s\n' 'gitforgeops:x:65532:' >> /etc/group \
    && install -d -o 65532 -g 65532 -m 0755 /repo

COPY --from=ferrum-edge --chmod=0755 /app/ferrum-edge /app/ferrum-edge
COPY --from=builder --chmod=0755 /build/target/release/gitforgeops /app/gitforgeops

ENV PATH="/app:${PATH}" \
    HOME=/tmp
WORKDIR /repo
USER 65532:65532

LABEL org.opencontainers.image.title="gitforgeops" \
      org.opencontainers.image.description="GitOps CLI for Ferrum Edge gateway configuration" \
      org.opencontainers.image.source="https://github.com/ferrum-edge/ferrum-edge-git-forge-ops"

ENTRYPOINT ["/app/gitforgeops"]
