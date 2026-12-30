#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
#
# The image's entrypoint: the CLI for a command, `node` for a script.
#
# The registry is `registry serve ...`, and every existing caller - docker-compose.yml, the image job in CI, the
# compose job - names that command and relies on the entrypoint to be the CLI. A host that runs one process per
# machine overrides the command and not the entrypoint, and `fly.toml` overrides it with `deploy/fly-start.mjs`,
# which is a script. So the first argument decides: a `.mjs`/`.js`/`.cjs` path runs under node, anything else is a
# CLI subcommand. Without this, the Fly process command becomes an argument to the CLI and the registry never
# starts.
set -e
case "$1" in
  *.mjs|*.js|*.cjs) exec node "$@" ;;
  *) exec node dist/src/cli.js "$@" ;;
esac
