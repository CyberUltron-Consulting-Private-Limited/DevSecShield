#!/usr/bin/env bash
# install.sh - install DevSecShield from this extracted on-prem bundle on an air-gapped host (docs/onprem/INSTALL.md).
#
#   install.sh --ui-host <name> --admin-email <address> [options]      (--help lists them)
#
# Order (plan section f): the bundle check (every file against SHA256SUMS, nothing extra, no symlink, strict
# bundle.env), the host check (docker, compose 2.20+, openssl 1.1.1+, disk, subnets), docker load and the per-image
# check, the single Alembic head; then, under umask 077, .env / backend.env with fresh secrets, TLS, the files of the
# install directory, compose up --wait and the first administrator. Nothing is loaded before the bundle check passes.
# Stdout carries only the summary: the URLs, the CA file, how to read sign-in codes and the administrator's single-use
# set-password link (printed once). No other secret is printed, logged or put in a command line.
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC2034 # read by lib/common.sh (log, die)
DSS_LOG_TAG=install
# shellcheck source=lib/common.sh
. "${HERE}/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: install.sh --ui-host <name> --admin-email <address> [options]

Installs DevSecShield from this extracted bundle (docs/onprem/INSTALL.md). The API host name and the HTTPS port come
from the bundle (the --api-url it was built for); the UI is served on the same HTTPS port.

  --dir <dir>                  install directory (default /opt/devsecshield); must not hold an install yet
  --project <name>             compose project name (default devsecshield)
  --ui-host <name>             host name of the UI (required; not the API host)
  --bind <IPv4 address>        address nginx publishes its ports on (default 0.0.0.0)
  --http-port <port>           HTTP port; it redirects to HTTPS (default 80)
  --internal-subnet <cidr>     the internal network of every service (default 172.30.240.0/24; /16 to /26)
  --edge-subnet <cidr>         nginx's edge network (default 172.30.241.0/24); neither may overlap a Docker
                               network of this host
  --admin-email <address>      the first administrator (required)
  --admin-first-name <name>    (default Admin)
  --admin-last-name <name>     (default User)
  --credits <n>                credits of the administrator's team (default 100000)
  --tls-cert <file>            your certificate (PEM, leaf first, then intermediates) naming both host names; without
                               it install creates a local CA and a certificate from it
  --tls-key <file>             the certificate's private key (PEM, no passphrase)
  --tls-ca <file>              the CA that issued --tls-cert (checked, and kept as tls/ca.crt)
  --smtp-host <host>           send mail through this relay instead of the bundled Mailpit (needs --intranet)
  --smtp-port <port>           relay port (default 587)
  --smtp-security <mode>       starttls | ssl | none (default starttls; none cannot be used with --smtp-user)
  --smtp-user <name>           relay login
  --smtp-password-file <file>  file whose first line is the relay password (- reads it from stdin)
  --mail-from <address>        sender of the mails (default devsecshield@<ui host>)
  --intranet                   give six services a route to this host's networks (mail relay, Git servers, a model,
                               integrations, DAST targets); default: no route out at all
  --yes                        do not ask for confirmation
  -h, --help                   this help

Env: DSS_CONTAINERD_ROOT  where containerd keeps images, for the disk check (default: from the containerd config)
     DSS_WAIT_TIMEOUT     seconds `compose up --wait` waits for every service to be healthy (default 900)
EOF
}

DIR=/opt/devsecshield
PROJECT=devsecshield
UI_HOST=""
BIND=0.0.0.0
HTTP_PORT=80
INTERNAL_SUBNET=172.30.240.0/24
EDGE_SUBNET=172.30.241.0/24
ADMIN_EMAIL=""
ADMIN_FIRST=Admin
ADMIN_LAST=User
CREDITS=100000
TLS_CERT=""
TLS_KEY=""
TLS_CA=""
SMTP_HOST=""
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USER=""
SMTP_PASSWORD_FILE=""
MAIL_FROM=""
INTRANET=0
YES=0

need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value (see --help)"; }
# shellcheck disable=SC2034 # YES is read by lib/common.sh (confirm)
while (($#)); do
  case "$1" in
    --dir) need_value "$@"; DIR=$2; shift 2 ;;
    --project) need_value "$@"; PROJECT=$2; shift 2 ;;
    --ui-host) need_value "$@"; UI_HOST=$2; shift 2 ;;
    --bind) need_value "$@"; BIND=$2; shift 2 ;;
    --http-port) need_value "$@"; HTTP_PORT=$2; shift 2 ;;
    --internal-subnet) need_value "$@"; INTERNAL_SUBNET=$2; shift 2 ;;
    --edge-subnet) need_value "$@"; EDGE_SUBNET=$2; shift 2 ;;
    --admin-email) need_value "$@"; ADMIN_EMAIL=$2; shift 2 ;;
    --admin-first-name) need_value "$@"; ADMIN_FIRST=$2; shift 2 ;;
    --admin-last-name) need_value "$@"; ADMIN_LAST=$2; shift 2 ;;
    --credits) need_value "$@"; CREDITS=$2; shift 2 ;;
    --tls-cert) need_value "$@"; TLS_CERT=$2; shift 2 ;;
    --tls-key) need_value "$@"; TLS_KEY=$2; shift 2 ;;
    --tls-ca) need_value "$@"; TLS_CA=$2; shift 2 ;;
    --smtp-host) need_value "$@"; SMTP_HOST=$2; shift 2 ;;
    --smtp-port) need_value "$@"; SMTP_PORT=$2; shift 2 ;;
    --smtp-security) need_value "$@"; SMTP_SECURITY=$2; shift 2 ;;
    --smtp-user) need_value "$@"; SMTP_USER=$2; shift 2 ;;
    --smtp-password-file) need_value "$@"; SMTP_PASSWORD_FILE=$2; shift 2 ;;
    --mail-from) need_value "$@"; MAIL_FROM=$2; shift 2 ;;
    --intranet) INTRANET=1; shift ;;
    --yes) YES=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

# ------------------------------------------------------------------------------------------------ arguments
HOST_RE='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
EMAIL_RE='^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$'
port_ok() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535)); }
name_ok() { [[ "$1" =~ ^[^[:cntrl:]]{1,64}$ && "$1" != -* ]]; }

[[ -n "${UI_HOST}" ]] || die "--ui-host is required (see --help)"
[[ -n "${ADMIN_EMAIL}" ]] || die "--admin-email is required (see --help)"
UI_HOST="${UI_HOST,,}"
[[ "${UI_HOST}" =~ ${HOST_RE} && ${#UI_HOST} -le 253 ]] || die "--ui-host ${UI_HOST} is not a host name"
[[ "${ADMIN_EMAIL}" =~ ${EMAIL_RE} ]] || die "--admin-email ${ADMIN_EMAIL} is not an email address"
[[ "${PROJECT}" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] ||
  die "--project must be lower-case letters, digits, - or _ (starting with a letter or digit)"
[[ "${BIND}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] &&
  ((10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 &&
    10#${BASH_REMATCH[4]} <= 255)) || die "--bind ${BIND} is not an IPv4 address"
port_ok "${HTTP_PORT}" || die "--http-port ${HTTP_PORT} is not a port number"
HTTP_PORT=$((10#${HTTP_PORT}))
for c in "${INTERNAL_SUBNET}" "${EDGE_SUBNET}"; do
  cidr_valid "${c}" || die "subnet ${c} must be an IPv4 network address with a /16 to /26 prefix (e.g. 172.30.240.0/24)"
done
if cidrs_overlap "${INTERNAL_SUBNET}" "${EDGE_SUBNET}"; then die "--internal-subnet and --edge-subnet overlap"; fi
name_ok "${ADMIN_FIRST}" || die "--admin-first-name must be 1-64 printable characters"
name_ok "${ADMIN_LAST}" || die "--admin-last-name must be 1-64 printable characters"
[[ "${CREDITS}" =~ ^[0-9]{1,12}$ ]] || die "--credits must be a whole number"
if [[ -n "${TLS_CERT}${TLS_KEY}" && (-z "${TLS_CERT}" || -z "${TLS_KEY}") ]]; then
  die "--tls-cert and --tls-key go together"
fi
[[ -z "${TLS_CA}" || -n "${TLS_CERT}" ]] || die "--tls-ca needs --tls-cert and --tls-key"
SMTP_PASSWORD=""
if [[ -n "${SMTP_HOST}" ]]; then
  SMTP_HOST="${SMTP_HOST,,}"
  [[ "${SMTP_HOST}" =~ ${HOST_RE} ]] || die "--smtp-host ${SMTP_HOST} is not a host name or IPv4 address"
  port_ok "${SMTP_PORT}" || die "--smtp-port ${SMTP_PORT} is not a port number"
  [[ "${SMTP_SECURITY}" =~ ^(starttls|ssl|none)$ ]] || die "--smtp-security must be starttls, ssl or none"
  if [[ "${SMTP_SECURITY}" == none && -n "${SMTP_USER}" ]]; then
    die "--smtp-security none cannot be used with --smtp-user: the password would cross the network in clear text"
  fi
  [[ -z "${SMTP_USER}" ]] || name_ok "${SMTP_USER}" || die "--smtp-user must be 1-64 printable characters"
  ((INTRANET)) || die "--smtp-host needs --intranet: without it the backend has no route to the relay"
elif [[ -n "${SMTP_USER}${SMTP_PASSWORD_FILE}" ]]; then
  die "--smtp-user and --smtp-password-file need --smtp-host"
fi
MAIL_FROM="${MAIL_FROM:-devsecshield@${UI_HOST}}"
[[ "${MAIL_FROM}" =~ ${EMAIL_RE} ]] || die "--mail-from ${MAIL_FROM} is not an email address"
DIR="$(realpath -m -- "${DIR}")"
[[ "${DIR}" != / && "${DIR}" != "${HERE}" && "${DIR}" != "${HERE}/"* ]] || die "--dir ${DIR} cannot be / or inside the bundle"

# ------------------------------------------------------------------------------------------------ the bundle, the host
require_bundle_root "${HERE}"
verify_bundle "${HERE}"
BUNDLE_ENV="${HERE}/bundle.env"
VERSION="$(env_get "${BUNDLE_ENV}" DSS_BUNDLE_VERSION)"
API_URL="$(env_get "${BUNDLE_ENV}" DSS_API_URL)"
hp="$(url_host_port "${API_URL}")"
API_HOST="${hp% *}"
HTTPS_PORT="${hp#* }"
SUFFIX=""
if [[ "${HTTPS_PORT}" != 443 ]]; then SUFFIX=":${HTTPS_PORT}"; fi
UI_URL="https://${UI_HOST}${SUFFIX}"
[[ "${UI_HOST}" != "${API_HOST}" ]] || die "--ui-host must differ from the API host ${API_HOST} (the bundle's --api-url)"
[[ "${HTTP_PORT}" != "${HTTPS_PORT}" ]] || die "--http-port ${HTTP_PORT} is the bundle's HTTPS port"
[[ ! -e "${DIR}/.env" ]] || die "${DIR} already holds an install (${DIR}/.env exists): upgrade it with upgrade.sh --dir ${DIR}"

preflight "${HERE}/images/devsecshield-images-${VERSION}.tar.gz"
check_subnets_free "${INTERNAL_SUBNET}" "${EDGE_SUBNET}"
volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=${PROJECT}")" || die "docker volume ls failed"
[[ -z "${volumes}" ]] || die "Docker volumes of the compose project ${PROJECT} already exist (an earlier install?):" \
  "choose another --project, or remove that install's volumes first"
if [[ -n "${TLS_CERT}" ]]; then tls_check_customer "${TLS_CERT}" "${TLS_KEY}" "${TLS_CA}" "${UI_HOST}" "${API_HOST}"; fi
if [[ -n "${SMTP_PASSWORD_FILE}" ]]; then
  if [[ "${SMTP_PASSWORD_FILE}" == - ]]; then
    IFS= read -r SMTP_PASSWORD || true
  else
    [[ -f "${SMTP_PASSWORD_FILE}" && -r "${SMTP_PASSWORD_FILE}" ]] || die "cannot read --smtp-password-file ${SMTP_PASSWORD_FILE}"
    IFS= read -r SMTP_PASSWORD <"${SMTP_PASSWORD_FILE}" || true
  fi
  SMTP_PASSWORD="${SMTP_PASSWORD%$'\r'}"
  [[ -n "${SMTP_PASSWORD}" ]] || die "--smtp-password-file holds no password"
  [[ "${SMTP_PASSWORD}" =~ ^[^[:cntrl:]\']{1,256}$ ]] ||
    die "the SMTP password must be 1-256 printable characters without a single quote"
fi
confirm "Install DevSecShield ${VERSION} into ${DIR} (UI ${UI_URL}, API ${API_URL})?" yes

# ------------------------------------------------------------------------------------------------ images
load_and_verify_images "${HERE}"
KIND="$(image_store_kind)"
HEAD="$(alembic_heads "$(image_ref_for "${BUNDLE_ENV}" BACKEND "${KIND}")")"
[[ "${HEAD}" == "$(env_get "${BUNDLE_ENV}" DSS_ALEMBIC_HEAD)" ]] ||
  die "the backend image's Alembic head ${HEAD} is not the one the bundle records"
log "one Alembic head: ${HEAD}"

# ------------------------------------------------------------------------------------------------ the install
incomplete() { # EXIT trap: an install that stopped after writing its files cannot be repeated in place
  local rc=$?
  if ((rc != 0)) && [[ -e "${DIR}/.env" ]]; then
    if [[ -x "${DIR}/bin/dss.sh" ]]; then
      log "the install in ${DIR} is incomplete; to start over: ${DIR}/bin/dss.sh compose down -v && rm -rf ${DIR}"
    else
      log "the install in ${DIR} is incomplete; to start over: rm -rf ${DIR}"
    fi
  fi
}
trap incomplete EXIT

mkdir -p "${DIR}"
chmod 750 "${DIR}"
ENV_FILE="${DIR}/.env"
BACKEND_ENV="${DIR}/backend.env"
render_env "${HERE}/compose/env.template" "${ENV_FILE}"
render_env "${HERE}/compose/backend.env.template" "${BACKEND_ENV}"
[[ "$(env_get "${BACKEND_ENV}" JWT_SECRET_KEY)" != "$(env_get "${BACKEND_ENV}" JWT_REFRESH_SECRET_KEY)" ]] ||
  die "the two JWT keys came out equal; run install.sh again"
set_env_line "${ENV_FILE}" COMPOSE_PROJECT_NAME "${PROJECT}"
set_env_line "${ENV_FILE}" DSS_BUNDLE_VERSION "${VERSION}"
for key in "${IMAGE_KEYS[@]}"; do
  set_env_line "${ENV_FILE}" "DSS_IMAGE_${key}" "$(image_ref_for "${BUNDLE_ENV}" "${key}" "${KIND}")"
done
set_env_line "${ENV_FILE}" FRONTEND_HOST "${UI_HOST}"
set_env_line "${ENV_FILE}" API_HOST "${API_HOST}"
set_env_line "${ENV_FILE}" HTTP_PORT "${HTTP_PORT}"
set_env_line "${ENV_FILE}" HTTPS_PORT "${HTTPS_PORT}"
set_env_line "${ENV_FILE}" DSS_BIND "${BIND}"
set_env_line "${ENV_FILE}" DSS_INTERNAL_SUBNET "${INTERNAL_SUBNET}"
set_env_line "${ENV_FILE}" DSS_EDGE_SUBNET "${EDGE_SUBNET}"
set_env_line "${ENV_FILE}" DSS_PROXY_IP "$(proxy_ip_of "${INTERNAL_SUBNET}")"
set_env_line "${ENV_FILE}" DSS_INTERNAL_IP_RANGE "$(upper_half_of "${INTERNAL_SUBNET}")"
set_env_line "${ENV_FILE}" DSS_INTRANET "${INTRANET}"
set_env_line "${BACKEND_ENV}" CORS_ORIGINS "${UI_URL}"
set_env_line "${BACKEND_ENV}" CBOM_PUBLIC_APP_URL "${UI_URL}"
set_env_line "${BACKEND_ENV}" MAIL_FROM "${MAIL_FROM}"
if [[ -n "${SMTP_HOST}" ]]; then
  set_env_line "${ENV_FILE}" DSS_MAILPIT 0
  set_env_line "${BACKEND_ENV}" SMTP_HOST "${SMTP_HOST}"
  set_env_line "${BACKEND_ENV}" SMTP_PORT "$((10#${SMTP_PORT}))"
  set_env_line "${BACKEND_ENV}" SMTP_SECURITY "${SMTP_SECURITY}"
  set_env_line "${BACKEND_ENV}" SMTP_USERNAME "${SMTP_USER}"
  # single quotes: compose reads the value literally (no ${...} expansion of a password)
  if [[ -n "${SMTP_PASSWORD}" ]]; then set_env_line "${BACKEND_ENV}" SMTP_PASSWORD "'${SMTP_PASSWORD}'"; fi
else
  set_env_line "${ENV_FILE}" DSS_MAILPIT 1
fi
log "wrote ${ENV_FILE} and ${BACKEND_ENV} (mode 600) with fresh secrets"

if [[ -n "${TLS_CERT}" ]]; then
  tls_install_customer "${DIR}/tls" "${TLS_CERT}" "${TLS_KEY}" "${TLS_CA}"
  log "TLS: your certificate, in ${DIR}/tls"
else
  tls_generate "${DIR}/tls" "${UI_HOST}" "${API_HOST}"
  log "TLS: a local CA (${DIR}/tls/ca.crt) and a 397-day certificate for ${UI_HOST} and ${API_HOST}"
fi
install_release_files "${HERE}" "${DIR}"
mkdir -p "${DIR}/backups"
chmod 700 "${DIR}/backups"
record_state "${HERE}" "${DIR}" "${HEAD}" install

log "starting the stack (compose up --wait, up to ${DSS_WAIT_TIMEOUT:-900} s)"
wait_healthy >&2 || die "the stack did not become healthy (output above); see ${DIR}/bin/dss.sh status and" \
  "${DIR}/bin/dss.sh compose logs <service>"

rc=0
LINK="$(backend_run -m backend.scripts.onprem_admin create --email "${ADMIN_EMAIL}" --first-name="${ADMIN_FIRST}" \
  --last-name="${ADMIN_LAST}" --credits "${CREDITS}")" || rc=$?
if ((rc == 3)); then
  log "an administrator already exists: a new set-password link for ${ADMIN_EMAIL} instead"
  rc=0
  LINK="$(backend_run -m backend.scripts.onprem_admin link --email "${ADMIN_EMAIL}")" || rc=$?
fi
((rc == 0)) || die "creating the first administrator failed (exit ${rc}, output above); the stack is running." \
  "Retry: ${DIR}/bin/dss.sh compose run --rm --no-deps -T --entrypoint ${BACKEND_PYTHON} migrate" \
  "-m backend.scripts.onprem_admin create --email ${ADMIN_EMAIL} --first-name <first> --last-name <last>"
[[ "${LINK}" =~ ^https://[^[:space:]]+/set_password#[^[:space:]]+$ ]] ||
  die "the administrator tool printed no set-password link; get one with: ${DIR}/bin/dss.sh admin-link ${ADMIN_EMAIL}"
history_add "${DIR}" "admin ${ADMIN_EMAIL}"
trap - EXIT
log "done"

printf '\nDevSecShield %s is installed in %s (compose project %s).\n' "${VERSION}" "${DIR}" "${PROJECT}"
printf '  UI:             %s/\n' "${UI_URL}"
printf '  API:            %s\n' "${API_URL}"
if [[ -f "${DIR}/tls/ca.key" ]]; then
  printf '  TLS CA:         %s (import it in the browsers and scan nodes that use this install)\n' "${DIR}/tls/ca.crt"
elif [[ -f "${DIR}/tls/ca.crt" ]]; then
  printf '  TLS:            your certificate; its CA: %s\n' "${DIR}/tls/ca.crt"
else
  printf '  TLS:            your certificate (%s)\n' "${DIR}/tls/fullchain.pem"
fi
if [[ -n "${SMTP_HOST}" ]]; then
  printf '  Sign-in codes:  mailed through %s:%s\n' "${SMTP_HOST}" "${SMTP_PORT}"
else
  printf '  Sign-in codes:  %s/bin/dss.sh mail %s\n' "${DIR}" "${ADMIN_EMAIL}"
fi
printf '  First sign-in:  open this single-use link (valid 7 days) and choose the password of %s:\n' "${ADMIN_EMAIL}"
printf '    %s\n' "${LINK}"
