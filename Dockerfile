FROM ferrumedge/ferrum-edge:v1.1.1@sha256:0eff61885c189f43cd884c93fa086575cc61104a21cb17a5d77ee3f20de4d05c AS ferrum-edge

FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder
# Override verification needs only Git's built-in local inspection commands.
# Reuse the reviewed builder's Git and its complete ELF dependency closure,
# including its loader, so Bookworm libraries never mix with Trixie's libc.
# No network helpers, templates, package installs, or new image inputs.
# The copied libraries have no dpkg record in the runtime image, so its Trivy
# scan cannot see them. Libraries in the copy with an open Debian advisory are
# assessed here by hand; the rest (glibc and the loader included) track the
# builder digest that Dependabot bumps. Revisit on every builder bump and
# whenever bookworm-security ships a listed fix.
# - zlib1g 1:1.2.13.dfsg-1: CVE-2026-76844 and CVE-2026-85091 (DSA-6613-1,
#   fixed for Trixie only) are in zlib's gzFile write layer (gz_write and
#   gz_vacate, reached through gzwrite/gzprintf). Git 2.39.5 calls no gz* file
#   function; it compresses only through deflate/inflate streams, so the
#   flawed code is unreachable, and no fixed Bookworm build exists to copy.
# - libpcre2-8-0: CVE-2026-103111 (DLA-4816-1, fixed in Bookworm
#   10.42-1+deb12u2) needs an attacker-controlled pattern compiled with JIT
#   (`git grep -P`, `--perl-regexp`). The pinned builder's dpkg metadata
#   lists 10.42-1+deb12u2, so it carries the fix; the verdict holds either way.
# Both verdicts hold only while the CLI's Git calls compile no regular
# expression and write no gzFile: fixed `rev-parse`, `merge-base`, `ls-tree`,
# `ls-files` and `hash-object` calls (src/policy/override_input.rs,
# src/state.rs), whose variable operands are hex-validated revisions or file
# paths after `--`. tests/unit/git_invocation_tests.rs is a tripwire, not a
# proof: it pins this builder's FROM line (so a digest bump fails until the
# assessment is redone), each process's construction chain and every Git call
# in src/ as exact text, and the hex check on the merge-base operands, and it
# checks that doctor runs exactly the bundled settings auditor and that it
# runs only `gh`. Its header lists what it cannot see and is reviewed by hand:
# arguments the validator launch adds in later statements, spawns hidden
# behind an alias or macro, build.rs (the build host's Git; the image build
# context excludes .git), and code-scanning.yml's fixed CI uses of this Git
# (`config` and `rev-parse HEAD` probes, and the override regression
# fixtures' `init`, `config`, `add`, `commit`, `ls-tree`, `rev-parse`,
# `status` and `update-index`).
# A new Bookworm advisory against the unchanged libraries would otherwise wait
# for the next builder bump, so the assessment is dated: the daily base image
# pin canary (.github/scripts/check_base_image_pin.py) fails and opens its
# tracking issue once the review-by date passes. Redo the assessment against
# Debian's security tracker before moving the dates, at most 92 days apart.
# Override Git assessment: last reviewed 2026-11-16, review by 2027-02-14.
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

# Debian security updates: libzstd1 1.5.7+dfsg-1+deb13u1 for CVE-2026-124851
# (HIGH), shadow (login.defs, passwd) 1:4.17.4-2+deb13u1 for CVE-2026-135901,
# and glibc (libc6, libc-bin) 2.41-12+deb13u6 for CVE-2026-136270 (HIGH). login.defs is Architecture: all, so both architectures pin
# the same file. Pin each .deb by version and SHA-256 from its
# content-immutable pool path (`debian-security/` or `debian/`); never consult
# a mutable package index here. A pool drops a version once a newer update
# supersedes it; the build then fails closed (404) and the base-image pin
# canary reports it.
# Pool file names omit a Debian epoch, so a package that has one declares it
# beside its pool (`epoch=N`), and the build refuses a .deb whose control
# `Version` is not exactly the reviewed `N:<file-name version>`. The canary
# compares that declared version with Trivy's fixed version.
ARG TARGETARCH
RUN set -eu; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    mkdir -p /opt/runtime-security-updates; \
    cd /opt/runtime-security-updates; \
    case "$arch" in \
      amd64) printf '%s  %s\n' \
        23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb \
        5573474d7bdfab60b27abdb6cbd5c5d4bf898e86d17fd8956eed6a4ebf1a4246 login.defs_4.17.4-2+deb13u1_all.deb \
        e7f364ab275542ba9cfdf0c6bec9276fbac3ef6fe27d3a65674bd29ba3d32096 passwd_4.17.4-2+deb13u1_amd64.deb \
        e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e libc6_2.41-12+deb13u6_amd64.deb \
        dd40c7d860e114b554160c0c2834b91dd2d8f01d0ed20c7c429621aee15dd3b0 libc-bin_2.41-12+deb13u6_amd64.deb \
        > SHA256SUMS ;; \
      arm64) printf '%s  %s\n' \
        ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08 libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb \
        5573474d7bdfab60b27abdb6cbd5c5d4bf898e86d17fd8956eed6a4ebf1a4246 login.defs_4.17.4-2+deb13u1_all.deb \
        49acfe766c3dea4f760e330ff9f1142c052ba2198442a35ad7d22ecf65508f6f passwd_4.17.4-2+deb13u1_arm64.deb \
        ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30 libc6_2.41-12+deb13u6_arm64.deb \
        4974b72a1dbe563e3331c9072a670707773bd4c416cb06d3aad7c1962703e468 libc-bin_2.41-12+deb13u6_arm64.deb \
        > SHA256SUMS ;; \
      *) echo "unsupported target architecture: $arch" >&2; exit 1 ;; \
    esac; \
    while read -r digest file; do \
      epoch=''; \
      case "$file" in \
        libzstd1_*) pool=debian-security/pool/updates/main/libz/libzstd ;; \
        login.defs_*|passwd_*) pool=debian-security/pool/updates/main/s/shadow epoch=1 ;; \
        libc6_*|libc-bin_*) pool=debian-security/pool/updates/main/g/glibc ;; \
        *) echo "unexpected package: $file" >&2; exit 1 ;; \
      esac; \
      version="${file#*_}"; version="${version%_*}"; \
      printf '%s %s\n' "$file" "${epoch:+$epoch:}$version" >> VERSIONS; \
      curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
        --retry 3 --retry-connrefused \
        "https://deb.debian.org/$pool/$file" --output "$file"; \
    done < SHA256SUMS; \
    sha256sum --check --strict SHA256SUMS; \
    while read -r file version; do \
      actual=$(dpkg-deb --field "$file" Version); \
      if [ "$actual" != "$version" ]; then \
        echo "unexpected Debian version in $file: $actual (reviewed $version)" >&2; exit 1; \
      fi; \
    done < VERSIONS; \
    rm SHA256SUMS VERSIONS

# Slim Debian runtime rather than distroless: the image is meant to be run
# directly (`docker run ... gitforgeops plan`) and in contexts that expect a
# usable /bin/sh, and several of its code paths shell out — `validate` execs
# `ferrum-edge`, overrides inspect Git. Trixie matches
# the glibc of the upstream ferrum-edge image so the copied binary links cleanly.
# The pinned base's installed package metadata (var/lib/dpkg/status, both
# architectures) already carries libpcre2-8-0 10.46-1~deb13u3 and liblzma5
# 5.8.1-1+deb13u2, the fixes for CVE-2026-103111 and DSA-6549-1 /
# GHSA-5qpq-xqfv-j9pg, and zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1, the fixes
# for CVE-2026-76844 / CVE-2026-85091, so none of those are pinned here. It
# still carries libzstd1 1.5.7+dfsg-1 and login.defs and passwd 1:4.17.4-2
# (the reviewed security fixes are +deb13u1), and libc6 and libc-bin
# 2.41-12+deb13u5 from the Debian 13.8 glibc update (the reviewed fix for
# CVE-2026-136270 is +deb13u6). Keep these exact-version, SHA-256
# verified package updates until the base's installed package metadata confirms it
# already carries the fixes. Never `apt-get`.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# Install only bytes the builder already verified against the reviewed digests.
COPY --from=builder /opt/runtime-security-updates /tmp/runtime-security-updates
RUN dpkg --install /tmp/runtime-security-updates/*.deb \
    && rm -rf /tmp/runtime-security-updates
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
