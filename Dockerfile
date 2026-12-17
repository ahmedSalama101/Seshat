# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
#
# A registry in a container.
#
# Built and run by the `image` job in .github/workflows/ci.yml on every push: the job builds this
# file, starts the image behind a certificate from a private CA, and lets the HEALTHCHECK below
# decide, then fetches /health through that CA. docs/DEPLOYMENT.md shows the same deployment proved
# without a container.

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
RUN npm run build:image

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
# The registry writes to /data; nothing else in the image is writable by the process.
RUN addgroup -S seshat && adduser -S -G seshat seshat && mkdir -p /data && chown seshat:seshat /data
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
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
ENTRYPOINT ["node", "dist/src/cli.js"]
CMD ["registry", "serve", "--dir", "/data", "--port", "8080", "--host", "0.0.0.0", "--log-json"]
