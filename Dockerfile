# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
#
# A registry in a container.
#
# Built and run by the `image` job in .github/workflows/ci.yml on every push: the job builds this
# file, starts the image behind a certificate from a private CA, and lets the HEALTHCHECK below
# decide, then fetches /health through that CA. docs/DEPLOYMENT.md shows the same deployment proved
# without a container.

# The registry verifies a proof of unique possession on every first registration (R-063), and verifying one needs the
# proving system: the zk package's verifier, the circuit artifact, and the pinned reference string. So the image
# carries them, checks their digests at start, and refuses to run when one does not match. A registry that cannot
# verify a proof admits nobody, and an image that pretended to verify would be worse than one that refused.
FROM node:22-alpine AS build
WORKDIR /app
# One runtime dependency, and the lockfile is the only thing that decides which one.
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.image.json ./
# src/cli.ts imports ../demo/work.js for `seshat work demo`, so a stage that copies only src fails to
# typecheck. The image build compiles src and demo through tsconfig.image.json, which is exactly the
# set of directories copied here: the repository tsconfig also includes test/, and .dockerignore
# keeps test/ out of the build context, so a COPY of it cannot resolve (the first real build failed
# on precisely that).
COPY src ./src
COPY demo ./demo
COPY zk ./zk
RUN npm run build:image
# The proving system, built where it lives: its own dependencies and its own compiled output.
RUN cd zk && npm ci && npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
# The registry writes to /data; nothing else in the image is writable by the process.
RUN addgroup -S seshat && adduser -S -G seshat seshat && mkdir -p /data && chown seshat:seshat /data
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
# The zk package: its compiled verifier, its artifact, and its reference string. The reference string is the 8.1 MB
# of BN254 points a verification reads, and it is read from here rather than fetched: a verifier that downloads its
# own points verifies against whatever it was served.
COPY --from=build /app/zk/dist ./zk/dist
COPY --from=build /app/zk/artifacts ./zk/artifacts
COPY --from=build /app/zk/crs ./zk/crs
COPY --from=build /app/zk/node_modules ./zk/node_modules
COPY --from=build /app/zk/package.json ./zk/package.json
# The C7 refresh and the supervisor that runs it beside the registry. Both are plain scripts that read the
# compiled output above, so they are copied rather than built, and `deploy/fly-start.mjs` is what a host that
# runs one process per machine starts (see fly.toml).
COPY scripts/c7-refresh.mjs ./scripts/c7-refresh.mjs
COPY scripts/c7-seed.mjs ./scripts/c7-seed.mjs
COPY deploy/fly-start.mjs ./deploy/fly-start.mjs
COPY deploy/fly-entrypoint.sh ./deploy/fly-entrypoint.sh
ENV SESHAT_ZK_ROOT=/app/zk
ENV SESHAT_CRS_DIR=/app/zk/crs
USER seshat
EXPOSE 8080
VOLUME ["/data"]
# /ready, not /health: a draining registry is healthy and must not receive traffic.
#
# The target is a variable because the probe has to follow the server: the first real run of this
# image served on 8443 over TLS while the probe fetched 8080, so the container reported unhealthy
# for ever while it was answering on the port it was told to use. Set SESHAT_HEALTHCHECK_URL to the
# URL the process actually serves - https, and the same port, when TLS is on.
ENV SESHAT_HEALTHCHECK_URL=http://127.0.0.1:8080/ready
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch(process.env.SESHAT_HEALTHCHECK_URL).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
# --require-https behind a proxy that terminates TLS; the registry still refuses plain HTTP for
# anything but the probe paths, and the probe uses /ready over the loopback.
# The entrypoint dispatches: a script path runs under node, anything else is a CLI subcommand. A host that runs
# one process per machine overrides the command and not the entrypoint, and `fly.toml` overrides it with
# `deploy/fly-start.mjs`, which starts this same command and the C7 refresh beside it. Every existing caller -
# docker-compose.yml, the image job, the compose job - still names `registry serve ...` and still gets the CLI.
ENTRYPOINT ["deploy/fly-entrypoint.sh"]
CMD ["registry", "serve", "--dir", "/data", "--port", "8080", "--host", "0.0.0.0", "--log-json"]
