# DevSecShield on-prem / air-gap edition: install guide

This guide installs the full DevSecShield platform on one Linux host from an offline bundle. The host needs no
internet access: every image, script and data file comes from the bundle, and the default install opens no outbound
connection. Browsers and scan nodes connect inbound to the host over HTTPS.

The scripts named here are in the bundle root (`install.sh`, `upgrade.sh`) and, after the install, in
`<install dir>/bin/` (`dss.sh`, `backup.sh`, `restore.sh`, `upgrade.sh`). Every script prints its options with
`--help`. In the examples, `/opt/devsecshield` is the install directory (the default of `--dir`), and
`dss.example.internal` / `dss-api.example.internal` are the two host names.

## What works offline

| Works fully offline | Needs an AI provider (not available offline) |
|---|---|
| CBOM code scans (repository upload or zip) and their results pages | SAST scans |
| CBOM sources: scan nodes, network ranges, certificate stores, cloud and IdP sources the host can reach | IaC scans |
| AI-BOM scans | The SCA chat |
| The built-in crypto knowledge base (`offline-data/crypto_kb.json`) | LLM scans |
| The bundled OSV snapshot for dependency advisories (`offline-data/osv_snapshot.json`) | DAST scans |
| Exports, compliance views, users, teams, sign-in codes (bundled Mailpit) | |

Scans of the right-hand column start, then end "failed" because no model is reachable. The CBOM AI assistant is off
by default; [AI options](#ai-options) shows how to point it at a model on your own network.

## Requirements

| Item | Requirement |
|---|---|
| Platform | Linux x86_64 (linux/amd64 images only) |
| Docker | Docker Engine 24 or newer with the Compose plugin 2.20 or newer. The containerd image store is recommended (the default of Docker 29): image references are then pinned by digest. The classic image store is supported: install checks each image ID instead and prints a warning |
| Host tools | bash 4.4 or newer, GNU coreutils, findutils, sed and awk, tar, gzip, sha256sum, OpenSSL 1.1.1 or newer. Python is not needed on the host |
| CPU and memory | Minimum 8 vCPU and 16 GB RAM; recommended 16 vCPU and 32 GB RAM. install warns below the minimum |
| Disk | At least 150 GB free SSD. The bundle is about 7 GB, the unpacked images about 25 GB, plus your data. install refuses to load when the disk that holds Docker's images has less than 3.3 times the image archive plus 20 GiB free |
| DNS | Two names that resolve to the host: one for the UI (`--ui-host`) and one for the API (fixed when the bundle is built, see [Build](#build)) |
| Ports | 80 and 443, or the ports you choose (`--http-port`; the HTTPS port comes from the bundle's API URL) |
| Subnets | Two free IPv4 subnets for Docker (defaults `172.30.240.0/24` internal and `172.30.241.0/24` edge). install refuses a subnet that overlaps a Docker network of the host |

install also checks the disk where containerd keeps its images. When it cannot read that place from the containerd
configuration, set `DSS_CONTAINERD_ROOT=<dir>`.

## Build

The bundle is built on a connected machine from a clean checkout of this repository, for one API URL: the frontend
has the API URL inlined at build time, so an install serves the API on exactly that host and port.

```sh
scripts/onprem/build-bundle.sh --api-url https://dss-api.example.internal --out /srv/bundles
```

| Option | Meaning |
|---|---|
| `--api-url <url>` | `https://<api host>[:port]` the installs of this bundle serve the API on (required) |
| `--out <dir>` | where the bundle goes (required; not inside the checkout) |
| `--version <v>` | bundle version (default `<UTC YYYY.MM.DD>-<12-character commit>`) |
| `--image-prefix <p>` | image repository prefix, `localhost/...` (default `localhost/devsecshield-onprem`) |
| `--node-image <name>` | the scan-node image name, `localhost/...` (default `localhost/zeroshield/cbom-scan-node`); refused when `<name>:<scan-node version>` already exists on the machine |
| `--grype-db <file>` | ship this Grype database archive as `offline-data/grype-db.tar.zst` (see [Grype database](#grype-database)) |
| `--allow-dirty` | build from a tree with uncommitted changes (the images then claim no commit) |
| `--no-archive` | skip the outer `.tar` |

The build machine needs Docker with the containerd image store, buildx, git, python3, sha256sum, tar and gzip (pigz
is used when present). The repository also has a manual GitHub Actions workflow that runs this command
(`.github/workflows/onprem-bundle.yml`, see `docs/ci/README.md`).

The output in `--out`:

```
devsecshield-onprem-<version>/
  MANIFEST.json  SHA256SUMS  bundle.env
  install.sh  upgrade.sh  backup.sh  restore.sh  dss.sh  lib/common.sh
  compose/      docker-compose.yml, docker-compose.intranet.yml, env.template, backend.env.template, nginx/,
                aibom-config-overlay/
  images/devsecshield-images-<version>.tar.gz     every image, one docker save archive
  node-artifacts/                                 scan-node image file, Helm chart, OVA/AMI kits
  offline-data/                                   crypto_kb.json, osv_snapshot.json [, grype-db.tar.zst]
  docs/INSTALL.md                                 this guide
devsecshield-onprem-<version>.tar
devsecshield-onprem-<version>.tar.sha256
```

`MANIFEST.json` records the build commit, the API URL, the component versions, the Alembic head, every image with
its digest (read from the saved archive itself) and the SHA-256 of every file. The build prints the SHA-256 of the
outer tar: publish it to the operators out of band (a ticket, a signed mail, a phone call). It is the root of trust
for the bundle.

## Get the bundle

Copy `devsecshield-onprem-<version>.tar` and its `.tar.sha256` to the host. Check the value in the `.sha256` file
against the SHA-256 you received out of band, then check the file and extract it:

```sh
cat devsecshield-onprem-<version>.tar.sha256     # must show the published SHA-256
sha256sum -c devsecshield-onprem-<version>.tar.sha256
tar -xf devsecshield-onprem-<version>.tar
cd devsecshield-onprem-<version>
```

## Install

Run install.sh as root or as a member of the `docker` group, from the extracted bundle:

```sh
sudo ./install.sh --dir /opt/devsecshield --ui-host dss.example.internal \
  --admin-email admin@example.internal --admin-first-name Ada --admin-last-name Admin
```

| Option | Meaning |
|---|---|
| `--dir <dir>` | install directory (default `/opt/devsecshield`); must not hold an install yet |
| `--project <name>` | compose project name (default `devsecshield`) |
| `--ui-host <name>` | host name of the UI (required; not the API host) |
| `--bind <IPv4 address>` | address nginx publishes its ports on (default `0.0.0.0`) |
| `--http-port <port>` | HTTP port; it redirects to HTTPS (default 80) |
| `--internal-subnet <cidr>` | the internal network of every service (default `172.30.240.0/24`; /16 to /26) |
| `--edge-subnet <cidr>` | nginx's edge network (default `172.30.241.0/24`) |
| `--admin-email <address>` | the first administrator (required) |
| `--admin-first-name <name>`, `--admin-last-name <name>` | the administrator's name (defaults Admin, User) |
| `--credits <n>` | credits of the administrator's team (default 100000) |
| `--tls-cert <file>`, `--tls-key <file>`, `--tls-ca <file>` | your own certificate (see [TLS](#tls)) |
| `--smtp-host`, `--smtp-port`, `--smtp-security`, `--smtp-user`, `--smtp-password-file`, `--mail-from` | a mail relay instead of the bundled Mailpit (see [First sign-in](#first-sign-in-without-e-mail)) |
| `--intranet` | give six services a route to the host's networks (see [Intranet services](#intranet-services)) |
| `--yes` | do not ask for confirmation (otherwise install asks you to type `yes`) |

`DSS_WAIT_TIMEOUT` sets how many seconds install waits for every service to be healthy (default 900).

What install.sh checks, in this order. Nothing is loaded into Docker before step 3 has passed.

1. The options (host names, e-mail address, ports, subnets, TLS and SMTP combinations).
2. It runs from an extracted bundle root.
3. The bundle: no symlink or other non-regular file, `SHA256SUMS` lists exactly the files of the bundle (no missing,
   no extra file, `MANIFEST.json` and `bundle.env` included), `sha256sum --strict -c SHA256SUMS` passes, and every
   value in `bundle.env` has its strict shape. A failure names the file and stops.
4. The install directory holds no `.env` yet (an existing install is upgraded with `upgrade.sh`).
5. The host: the Docker daemon answers, Compose 2.20 or newer, OpenSSL 1.1.1 or newer, sha256sum, tar and gzip,
   and enough disk for the images; a warning below 8 CPUs or 16 GB of memory.
6. The two subnets overlap no Docker network of the host, and no Docker volume of the compose project exists.
7. Your certificate, when given: the key matches, and the certificate names both host names.
8. `docker load` of the image archive, then every image is checked against `bundle.env`: on the containerd store
   `<ref>@<digest>` must resolve, on the classic store the image ID must equal the recorded config digest. On a
   mismatch install removes only the image tags the bundle defines and stops.
9. The backend image has exactly one Alembic head, the one the bundle records.

Then install writes the files, starts the stack with `compose up --wait` (a one-shot `migrate` service runs the
database migrations first), creates the first administrator and prints a summary. Logs go to stderr; stdout
carries only the summary, which contains the set-password link once. Keep that output private, for example
`./install.sh ... > install.out; chmod 600 install.out`.

Where the files go:

| Path in the install directory | Mode | Content |
|---|---|---|
| `.` | 0750 | the install |
| `.env` | 0600 | compose settings, image references, host names, ports, subnets, offline flags and the generated database, broker and object-store passwords |
| `backend.env` | 0600 | settings of the backend-image services: generated JWT keys, the Fernet key, mail and AI settings |
| `docker-compose.yml`, `docker-compose.intranet.yml`, `env.template`, `backend.env.template` | 0644 | the stack |
| `nginx/` | 0755 | the TLS site configuration |
| `aibom-config-overlay/`, `node-artifacts/` | | the AI-BOM configuration overlay and the scan-node downloads |
| `tls/` | 0700 | `ca.key` (0600), `ca.crt` (0644), `privkey.pem` (0600), `fullchain.pem` (0644) |
| `bin/` | 0755 | `dss.sh`, `backup.sh`, `restore.sh`, `upgrade.sh` and `lib/common.sh` |
| `state/` | 0750 | `VERSION`, `MANIFEST.json`, `alembic-head`, `history.log` |
| `backups/` | 0700 | backups (files 0600) |
| `releases/<version>/files.tar.gz` | 0700 | the files of a release an upgrade replaced |

Generated secrets are written to files only, under umask 077, and never printed. If install stops after it wrote
its files, it prints how to start over (`bin/dss.sh compose down -v` and remove the directory).

## TLS

TLS is mandatory. nginx serves the UI host and the API host on the HTTPS port and redirects HTTP to HTTPS.

**Generated (default).** install creates a local certificate authority (ECDSA P-256, 10 years) in `tls/ca.crt` +
`tls/ca.key`, and a certificate for both host names (397 days). nginx mounts only `fullchain.pem` and
`privkey.pem`, never the CA key.

- Import `tls/ca.crt` as a trusted root in the browsers that use the install.
- Give it to every scan node: mount it and set `ZS_CA_FILE` (see [Scan nodes](#scan-nodes)).
- Renew the certificate with `bin/dss.sh renew-cert` (a new 397-day certificate from the same CA, then nginx
  restarts). `upgrade.sh` renews it automatically when fewer than 30 days remain. `bin/dss.sh status` shows the
  expiry date.

**Your own certificate.** Pass `--tls-cert <file>` (PEM, leaf first, then intermediates) and `--tls-key <file>`
(PEM, no passphrase), and optionally `--tls-ca <file>` (the issuing CA, checked and kept as `tls/ca.crt`). The
certificate must name both host names (a one-label wildcard counts). To replace it later, overwrite
`tls/fullchain.pem` and `tls/privkey.pem` in place, then run `bin/dss.sh compose restart nginx`.

## First sign-in without e-mail

The install needs no mail server. The first administrator signs in like this:

1. install prints a single-use set-password link for `--admin-email`, valid 7 days
   (`https://<ui host>/set_password#...`). Open it and choose a password. You are signed in; no code is needed for
   this first step.
2. Later sign-ins use the e-mail address, the password and a 6-digit code. The bundled Mailpit receives every mail
   the platform sends; it is on the internal network only and is never published. Read the newest mail to an
   address with:

   ```sh
   /opt/devsecshield/bin/dss.sh mail admin@example.internal
   ```

   It prints the subject, the date and the text, which holds the code (or an invitation or set-password link for
   other users).
3. If the link expired or was lost: `bin/dss.sh admin-link admin@example.internal` prints a new one (7 days; older
   links and sessions of that account are revoked).

The administrator's team gets `--credits` credits (default 100000).

**A mail relay instead of Mailpit.** For production, send the mails through your SMTP relay. The backend then needs
a route to it, so `--intranet` is required:

```sh
sudo ./install.sh --ui-host dss.example.internal --admin-email admin@example.internal --intranet \
  --smtp-host smtp.example.internal --smtp-port 587 --smtp-security starttls \
  --smtp-user devsecshield --smtp-password-file /root/smtp-password --mail-from devsecshield@example.internal
```

| Option | Meaning |
|---|---|
| `--smtp-host <host>` | the relay (needs `--intranet`) |
| `--smtp-port <port>` | relay port (default 587) |
| `--smtp-security <mode>` | `starttls`, `ssl` or `none` (default `starttls`; `none` cannot be used with `--smtp-user`) |
| `--smtp-user <name>` | relay login |
| `--smtp-password-file <file>` | a file whose first line is the relay password (`-` reads it from standard input) |
| `--mail-from <address>` | sender of the mails (default `devsecshield@<ui host>`) |

With a relay, Mailpit does not run and `dss.sh mail` refuses: the codes arrive in the users' mailboxes. A relay
with a private CA: set `SMTP_CA_FILE` in `backend.env` to a path inside the containers and mount the file with a
compose override.

## Scan nodes

Scan nodes are not part of the stack. They run inside your networks and connect to `https://<API host>` (the
bundle's API URL), so they need a route to the install's HTTPS port and a name lookup for the API host (DNS, or
`--add-host <api host>:<address>` on `docker run`).

The install serves the node downloads from `node-artifacts/`: in DevSecShield, open **CBOM Sources → Scan nodes →
Add scan node**, download the scan-node image file and its `.sha256` there, and run the commands the wizard shows on
the node host (`sha256sum -c`, `docker load -i`, `docker run --pull never ...`). The Helm chart and the OVA/AMI kits
are in the same place. `scan_node/README.md` describes every node setting.

With the generated certificate, the node must trust `tls/ca.crt`. Add to the wizard's `docker run`:

```sh
  -v /etc/devsecshield/ca.crt:/etc/zs-ca/ca.crt:ro -e ZS_CA_FILE=/etc/zs-ca/ca.crt \
```

## Intranet services

By default no service has a route out of the host. `install.sh --intranet` adds `docker-compose.intranet.yml`: a
normal bridge network, `egress`, for six services only: `backend`, `cbom-cloud-worker`, `integration-dispatcher`,
`scan-worker`, `cicd-worker` and `dast-worker`. Use it when the platform must reach your own systems: the mail
relay, self-hosted Git servers, an on-prem model, integration destinations or DAST targets.

What they may reach is still limited by allowlists, all empty by default:

| Setting | File | Meaning |
|---|---|---|
| `GIT_ALLOWED_HOSTS` | `.env` | self-hosted Git servers for repository scans: `host[:port]` or `http://host[:port]`, comma-separated |
| `DAST_ALLOWED_PRIVATE` | `.env` | DAST targets on private networks: CIDRs and/or host names (cloud metadata is always refused) |
| `INTEGRATION_ALLOWED_PRIVATE` | `backend.env` | integration destinations on private networks (Splunk, syslog, ServiceNow) |
| `CBOM_IDP_ALLOWED_PRIVATE`, `CBOM_EXTRA_CA_FILE` | `backend.env` | identity-provider metadata on private networks, and a private CA bundle for it |

After you edit `.env` or `backend.env`, apply the change with `bin/dss.sh compose up -d --wait`. `--intranet` is
set at install time (`DSS_INTRANET` in `.env`).

## Upgrade

Upgrade with the NEW bundle: check and extract it as in [Get the bundle](#get-the-bundle), then run its
`upgrade.sh` (not the one in the install's `bin/`):

```sh
cd devsecshield-onprem-<new version>
sudo ./upgrade.sh --dir /opt/devsecshield
```

| Option | Meaning |
|---|---|
| `--dir <dir>` | the install to upgrade (default `/opt/devsecshield`) |
| `--reapply` | install this bundle again although the install already runs its version |
| `--yes` | do not ask for confirmation |

What it does, in this order:

1. Checks the new bundle as install does.
2. Refuses the version the install already runs (unless `--reapply`) and a bundle built for another API URL than
   the install serves. Then checks the host as install does.
3. `docker load` and the per-image check.
4. Checks the new backend image has one Alembic head and knows the database's current revision. A database newer
   than the bundle is refused: there is no downgrade.
5. Takes an offline backup with `backup.sh --offline`. If the backup fails, nothing is changed.
6. Saves the current files in `releases/<old version>/files.tar.gz`.
7. Writes the new compose files, nginx, overlay, node downloads and scripts. In `.env` only the `DSS_IMAGE_*` and
   `DSS_BUNDLE_VERSION` lines change; keys a newer template adds are appended. Secrets are never touched.
8. Renews the generated TLS certificate when fewer than 30 days remain.
9. `compose up --wait --remove-orphans`: `migrate` runs the new migrations; volumes are kept.
10. Runs the CBOM estate backfill and agility heal (a failure only warns and prints the command to run it again),
    and records the upgrade in `state/history.log`.

The application is stopped during the backup and the switch. There is no automatic rollback. When an upgrade fails
after the switch began, it prints the backup it took and the commands to go back. To roll back by hand:

```sh
# the old images are still loaded; if you removed them: docker load -i <old bundle>/images/devsecshield-images-<old>.tar.gz
tar -xzf /opt/devsecshield/releases/<old version>/files.tar.gz -C /opt/devsecshield
/opt/devsecshield/bin/restore.sh /opt/devsecshield/backups/<backup taken by the upgrade> --yes
```

## Backup and restore

**Backup.**

```sh
/opt/devsecshield/bin/backup.sh                 # online, crash-consistent
/opt/devsecshield/bin/backup.sh --offline       # stops the application services (not the databases) meanwhile
```

| Option | Meaning |
|---|---|
| `--dir <dir>` | the install (default: the directory above the script's, else `/opt/devsecshield`) |
| `--out <dir>` | where the backup directory goes (default `<install dir>/backups`) |
| `--offline` | stop the application services during the backup (consistent); default: online, crash-consistent |

It writes `<out>/<UTC time>-<version>/` (mode 0700, every file 0600) and prints that directory on stdout:

| File | Content |
|---|---|
| `postgres.dump` | `pg_dump -Fc` of the database |
| `mongo.archive.gz` | `mongodump --archive --gzip` |
| `objects.tar.gz` | the MinIO object store (scan uploads, reports) |
| `backend-data.tar.gz` | the backend's data volume |
| `config.tar.gz` | `.env`, `backend.env` and `tls/`: **the install's secrets** |
| `BACKUP_MANIFEST.json`, `SHA256SUMS` | version, Alembic revision and the SHA-256 of every file |

A backup contains every secret of the install (database passwords, JWT keys, the Fernet key that encrypts stored
credentials, the TLS keys). Keep backups as safe as the host itself, and copy them off the host. Backups are not
encrypted.

**Restore.**

```sh
/opt/devsecshield/bin/restore.sh /opt/devsecshield/backups/<UTC time>-<version>
```

| Option | Meaning |
|---|---|
| `<backup dir>` | a directory `backup.sh` wrote |
| `--dir <dir>` | the install (default: the directory above the script's, else `/opt/devsecshield`) |
| `--yes` | do not ask (restore replaces ALL data of the install) |

restore.sh:

1. Checks the backup (`SHA256SUMS`: every file, nothing else, no symlink). Nothing is stopped before this passes.
2. Refuses a backup whose Alembic revision the installed release does not know (a backup of a newer release).
3. Asks you to type `restore`, unless `--yes`.
4. Runs `compose down -v` for this install's compose project only: its current data is removed.
5. Brings back the backup's secret keys (`.env`, `backend.env`) and `tls/`, so the data and its keys match. The
   image references, version, host names and ports stay the install's own.
6. Restores PostgreSQL, MongoDB, the object store and the backend's data.
7. `compose up --wait`: `migrate` upgrades a backup made by an older release.

The Grype database volume is not in a backup: import it again after a restore ([Grype database](#grype-database)).
To move an install to a new host, install the same (or a newer) bundle there with the same host names, then run
`restore.sh` with the backup; the backup's users and data replace the new install's administrator.

## Air gap

**Expected egress in the default install: none.** No service has a route off the host. Browsers and scan nodes
connect inbound to nginx.

How the stack is laid out:

- Every application service is only on the `<project>_internal` network, which Docker creates with
  `internal: true`: no route off the host and no DNS for outside names.
- nginx alone is also on `<project>_edge`, a bridge with IP masquerade off. It is the only service that publishes
  ports, because Docker cannot publish ports from an internal-only network.
- Every image is loaded from the bundle and referenced with `pull_policy: never`, so Compose never contacts a
  registry.

Check it on your host (`<project>` is `--project`, default `devsecshield`):

```sh
docker network inspect devsecshield_internal -f '{{.Internal}}'          # true
docker network inspect devsecshield_edge \
  -f '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' # false
/opt/devsecshield/bin/dss.sh compose ps --format '{{.Service}} {{.Ports}}'  # only nginx lists ports
```

To watch for outbound traffic, capture packets that leave the two subnets for any other address (replace the
subnets with yours). The capture must stay empty:

```sh
sudo tcpdump -i any -nn "(src net 172.30.240.0/24 or src net 172.30.241.0/24) and \
  not (dst net 172.30.240.0/24 or dst net 172.30.241.0/24)"
```

A connection a container tries without a route never reaches a wire. The kernel counts it in `OutNoRoutes` of the
`Ip:` lines of `/proc/net/snmp` in that container's network namespace (IPv6: `Ip6OutNoRoutes` in
`/proc/net/snmp6`). Read it before and after a period of use; the value must not grow:

```sh
pid="$(docker inspect -f '{{.State.Pid}}' devsecshield-backend-1)"
sudo nsenter -t "${pid}" -n grep '^Ip:' /proc/net/snmp
```

**Host firewall for the edge network.** IP masquerade is off on the edge network, so nginx cannot reach outside
addresses. As a second layer, drop every new connection that starts from the edge subnet and leaves the host
(replies to inbound connections are not new and still pass). Make the rule persistent with your distribution's
firewall tooling:

```sh
sudo iptables -I DOCKER-USER -s 172.30.241.0/24 -m conntrack --ctstate NEW -j DROP
```

**The offline defaults.** Each outbound path the product has, and the default that switches it off:

| Path | Default |
|---|---|
| Registry pulls (GHCR, Docker Hub) | none: `pull_policy: never`, images come from the bundle |
| `uv run` resolving packages at start | `UV_NO_SYNC=1`, `UV_OFFLINE=1` on every service that uses uv |
| PyPI / npm / GitHub metadata and OSV.dev / NVD advisories at read time | `DSS_SBOM_REGISTRY=0` |
| OSV live lookups or snapshot download | `CBOM_OSV_ONLINE` and `CBOM_OSV_SNAPSHOT_URL` unset: the shipped snapshot is used (a copy is in `offline-data/`) |
| Crypto knowledge base updates | the built-in file; never fetched |
| AI-BOM licence lookups on PyPI | off (the code default) |
| Certificate Transparency (crt.sh, Cert Spotter) | `CBOM_CT_DISCOVERY=0` |
| AWS, Azure, GCP, IdP and SSM collection | runs only for sources an operator adds, and has no route without `--intranet`; `CBOM_AWS_PRINCIPAL_ARN` empty |
| CBOM AI assistant (Bedrock or an OpenAI-compatible model) | `CBOM_AI_PROVIDER=off`, `CBOM_ALLOW_LLM` empty |
| SAST, IaC, SCA chat, LLM scans, DAST agent | not available offline (they need a model); the scans end "failed" |
| Semgrep metrics and version check | `SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0` |
| Grype database update and age check, Grype and Syft update checks | `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_VALIDATE_AGE=false`, `GRYPE_CHECK_FOR_APP_UPDATE=false`, `SYFT_CHECK_FOR_APP_UPDATE=false` |
| chromadb (posthog), Hugging Face and LangSmith telemetry | `ANONYMIZED_TELEMETRY=False`, `HF_HUB_OFFLINE=1`, `HF_HUB_DISABLE_TELEMETRY=1`, `TRANSFORMERS_OFFLINE=1`, `LANGCHAIN_TRACING_V2=false`, `LANGSMITH_TRACING=false`, `DO_NOT_TRACK=1` |
| Microsoft Graph mail | never: `SMTP_HOST` is always set (Mailpit or your relay) |
| Next.js telemetry; web fonts | `NEXT_TELEMETRY_DISABLED=1` in the image; fonts are self-hosted at build time |
| Mailpit and MinIO update checks | `MP_DISABLE_VERSION_CHECK=true`, `MINIO_UPDATE=off` |
| Git clone, integrations, DAST targets | only allow-listed hosts, and only reachable with `--intranet` |

The flags live in `.env` (most of them, with a comment each) and `backend.env` (`CBOM_AI_PROVIDER`,
`CBOM_ALLOW_LLM`, `CBOM_AWS_PRINCIPAL_ARN`).

## Grype database

SCA scans use Grype, which never downloads its vulnerability database on-prem. To get vulnerability matches, ship a
database archive: on a connected machine, download a Grype database archive (`.tar.zst`) for the Grype version of
the scan-worker image (0.121.2) from the listing URL that `grype db list` uses, and build the bundle with
`--grype-db <file>`. On the install host, import it into the shared `grype-db` volume:

```sh
/opt/devsecshield/bin/dss.sh compose run --rm --no-deps -T \
  -v "$PWD/offline-data/grype-db.tar.zst:/tmp/grype-db.tar.zst:ro" \
  --entrypoint grype scan-worker db import /tmp/grype-db.tar.zst
```

Run it from the extracted bundle directory. Import a newer archive the same way. Without a database, Grype has nothing to
match the components against.

## AI options

The AI features are off by default (`CBOM_AI_PROVIDER=off` in `backend.env`).

**A model on your own network (`openai_compat`).** The CBOM AI assistant can use any OpenAI-compatible server
(Ollama, vLLM, llama.cpp server, TGI) on a private address (loopback, RFC 1918 or ULA; other addresses are
refused). Nothing leaves your network. One way, with the model server on the install's internal network:

1. On a connected machine, save the model server's image (`docker save`) and download the model files. Copy both
   to the host, `docker load` the image and put the model files where the server reads them.
2. Start the server on the internal network, for example Ollama:

   ```sh
   docker run -d --name dss-ollama --restart unless-stopped --network devsecshield_internal \
     -v /srv/ollama:/root/.ollama ollama/ollama:<version>
   ```

3. In `/opt/devsecshield/backend.env`:

   ```sh
   CBOM_AI_PROVIDER=openai_compat
   CBOM_AI_BASE_URL=http://dss-ollama:11434/v1
   CBOM_AI_MODEL=<model name>
   ```

4. `bin/dss.sh compose up -d --wait`.

A model server on another host of your network needs `--intranet` (the backend then has a route to it). Size the
host for the model too: the memory limits of the stack's own services add up to about 32 GB. Stop a container you attached to
the internal network before `restore.sh`, which removes and re-creates the install's networks.

**Bedrock.** `CBOM_AI_PROVIDER=bedrock` calls AWS Bedrock (`bedrock-runtime.<region>.amazonaws.com`, or a Bedrock
PrivateLink endpoint in `CBOM_AI_BEDROCK_ENDPOINT_URL`). Use it only on connected sites or sites with PrivateLink,
and with `--intranet`; it is not an air-gap option.

SAST, IaC, the SCA chat, LLM scans and DAST stay unavailable in this edition (see [What works
offline](#what-works-offline)).

## Troubleshooting

| Symptom | What to do |
|---|---|
| install or upgrade stops with a file name | the bundle is damaged or was changed: copy it again and check the outer SHA-256 |
| "not enough disk where Docker stores images" | free space there, or point `DSS_CONTAINERD_ROOT` at the right place |
| a subnet "overlaps" | choose free subnets with `--internal-subnet` and `--edge-subnet` |
| "the stack did not become healthy" | `bin/dss.sh status` shows each service's state and health; then `bin/dss.sh compose logs <service>` |
| a service keeps restarting | `bin/dss.sh compose logs --tail 200 <service>` |
| the browser warns about the certificate | import `tls/ca.crt`, and check the URL uses the `--ui-host` name |
| no sign-in code | `bin/dss.sh mail <address>`; with a relay, check the relay's logs |
| the set-password link expired | `bin/dss.sh admin-link <address>` |
| a scan node cannot connect | it must resolve the API host, reach the HTTPS port and trust `tls/ca.crt` (`ZS_CA_FILE`) |

`bin/dss.sh status` prints the version, every service's state and health, and the certificate's expiry.
`bin/dss.sh compose <args>` runs any `docker compose` command for the install (its project, `.env`, override file
and profile), for example `bin/dss.sh compose ps` or `bin/dss.sh compose logs backend`. `state/history.log` lists
every install, upgrade, certificate renewal and restore.
