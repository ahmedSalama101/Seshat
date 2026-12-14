# TLS material

`docker-compose.yml` mounts this directory read-only at `/tls` and expects two files:

- `fullchain.pem` — the certificate, and any intermediates above it
- `privkey.pem` — the private key, mode 0600

Neither is in the repository. For a real deployment, put the certificate your authority issued
here. For a local run, `scripts/prove-deployment.sh` generates a self-signed pair in a temporary
directory instead of writing one into the repository.
