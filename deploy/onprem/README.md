# deploy/onprem: the on-prem / air-gap edition

The full DevSecShield platform on one host, from a verified offline bundle. Guide: [docs/onprem/INSTALL.md](../../docs/onprem/INSTALL.md).

- `docker-compose.yml`: the stack. Every application service is on an internal network; only nginx publishes ports.
- `docker-compose.intranet.yml`: `install.sh --intranet` adds a normal network to the six services that need the customer's network.
- `env.template`, `backend.env.template`: what `install.sh` turns into `.env` and `backend.env` (mode 600, never committed).
- `nginx/`: the TLS site (TLS is mandatory). `images.lock`: the pinned infrastructure images.
- Build a bundle on a connected machine with `scripts/onprem/build-bundle.sh`; install it with the bundle's `install.sh`.
- Never start this directory from the repository: an install lives in its own directory (`install.sh --dir`).
