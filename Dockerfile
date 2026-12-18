# syntax=docker/dockerfile:1
#
# Radish: Node 24 LTS + FreeRADIUS 3.2 on a FROM-scratch distroless runtime.
#   docker buildx build --target test .   runs every test, incl. real FreeRADIUS end-to-end
#   docker buildx build --target app  .   the image (default target)
#
# FreeRADIUS is built from the pinned upstream release (Alpine only ships the end-of-life 3.0
# line) with just the modules Radish uses; PACKAGE=yes skips the sample raddb certificates
# (Radish writes its own raddb and certificates at start-up).
# The runtime holds: node, radiusd + its modules and dictionaries, the shared libraries they
# link (musl, OpenSSL, libcurl, json-c, talloc), the CA bundle and a passwd with nonroot 65532.
# No shell, no package manager, no compiler.
# Alpine packages that ship are listed in the trimmed apk database, so Trivy/Sysdig see them.

ARG NODE_IMAGE=docker.io/library/node:24.24.0-alpine3.25
ARG FREERADIUS_VERSION=3.2.11
ARG FREERADIUS_SHA256=6cc6be535ca33ad13080b7d4114b75f810a946f11ae0788f54557a271066b114

# ── FreeRADIUS from source (build tools never reach the image) ───────────────────────────────
FROM ${NODE_IMAGE} AS freeradius
ARG FREERADIUS_VERSION
ARG FREERADIUS_SHA256
# hadolint ignore=DL3018
RUN apk add --no-cache bash build-base curl-dev json-c-dev linux-headers openssl-dev talloc-dev
WORKDIR /build
ADD --checksum=sha256:${FREERADIUS_SHA256} \
    https://github.com/FreeRADIUS/freeradius-server/releases/download/release_3_2_11/freeradius-server-${FREERADIUS_VERSION}.tar.gz /build/freeradius.tar.gz
RUN set -eux; \
    tar -xzf freeradius.tar.gz --strip-components=1; \
    ./configure --prefix=/opt/freeradius --localstatedir=/tmp --with-rlm_rest --with-openssl \
      --with-jsonc-include-dir=/usr/include/json-c --without-rlm_ldap --without-rlm_krb5 --without-rlm_perl \
      --without-rlm_python --without-rlm_python3 --without-rlm_sql --without-rlm_redis --without-rlm_rediswho \
      --without-rlm_couchbase --without-rlm_unbound --without-rlm_yubikey --without-rlm_eap_ikev2 \
      --without-rlm_eap_tnc --without-rlm_securid --without-rlm_pam --without-rlm_sqlippool; \
    make -j"$(nproc)" || make -j1; \
    PACKAGE=yes make install; \
    rm -rf /opt/freeradius/etc /opt/freeradius/include /opt/freeradius/share/man /opt/freeradius/share/doc /opt/freeradius/var; \
    find /opt/freeradius/bin -type f ! -name radiusd -delete; \
    find /opt/freeradius/lib -name '*.a' -delete; \
    strip /opt/freeradius/sbin/radiusd /opt/freeradius/lib/*.so; \
    LD_LIBRARY_PATH=/opt/freeradius/lib /opt/freeradius/sbin/radiusd -v

# ── distroless runtime root ──────────────────────────────────────────────────────────────────
FROM ${NODE_IMAGE} AS runtime-root
# hadolint ignore=DL3018
RUN apk add --no-cache json-c libcurl talloc
COPY --from=freeradius /opt/freeradius /opt/freeradius
COPY scripts/distroless-root.sh /usr/local/bin/distroless-root
RUN set -eux; \
    # ossl-modules: OpenSSL loads its providers with dlopen (FreeRADIUS needs "legacy" for the
    # MD4 behind MSCHAPv2), so ldd cannot see them; copy the directory explicitly.
    sh /usr/local/bin/distroless-root /rootfs /usr/local/bin/node /opt/freeradius /usr/lib/ossl-modules; \
    mkdir -p /rootfs/app /rootfs/data; \
    chown 65532:65532 /rootfs/data

# ── tests: unit + FreeRADIUS/TACACS+/LDAP integration (nothing from this stage ships) ─────────
FROM freeradius AS test
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY src ./src
COPY public ./public
COPY test ./test
ENV RADISH_FREERADIUS_PREFIX=/opt/freeradius
RUN npm test

# ── the image ────────────────────────────────────────────────────────────────────────────────
FROM scratch AS app
COPY --from=runtime-root /rootfs/ /
COPY package.json /app/package.json
COPY src /app/src
COPY public /app/public
WORKDIR /app
ENV NODE_ENV=production HOME=/tmp TMPDIR=/tmp RADISH_DATA_DIR=/data RADISH_RUN_DIR=/tmp/radish \
    RADISH_FREERADIUS_PREFIX=/opt/freeradius LD_LIBRARY_PATH=/opt/freeradius/lib
# Smoke tests without a shell: node:sqlite loads, radiusd links, and `radiusd -C` loads every
# module with a generated config (catches dlopen'ed pieces such as OpenSSL providers).
# Three exec-form RUNs on purpose: this stage is FROM scratch, so there is no shell to join them.
# hadolint ignore=DL3059
RUN ["/usr/local/bin/node", "-e", "import('node:sqlite').then(() => console.log('node', process.version, 'ok'))"]
# hadolint ignore=DL3059
RUN ["/opt/freeradius/sbin/radiusd", "-v"]
# hadolint ignore=DL3059
RUN ["/usr/local/bin/node", "src/selfcheck.js"]
USER 65532:65532
EXPOSE 8080 8081 1812/udp 1813/udp 4949
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/usr/local/bin/node", "/app/src/healthcheck.js"]
ENTRYPOINT ["/usr/local/bin/node", "src/server.js"]
