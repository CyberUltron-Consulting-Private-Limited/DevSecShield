#!/usr/bin/env bash
# dss.sh - day-to-day commands of a DevSecShield on-prem install (docs/onprem/INSTALL.md); install.sh puts it in
# <install dir>/bin/. Run `dss.sh --help` for the commands.
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC2034 # read by lib/common.sh (log, die)
DSS_LOG_TAG=dss
# shellcheck source=lib/common.sh
. "${HERE}/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: dss.sh [--dir <install dir>] <command> [arguments]

  compose <args...>     docker compose for this install (its project, .env, override file and profile),
                        e.g. dss.sh compose ps, dss.sh compose logs backend
  mail <address>        the newest mail to <address> in the bundled Mailpit: sign-in codes, invitations and
                        set-password links (internal only, never published)
  admin-link <address>  a new single-use set-password link for an account (7 days; older links and sessions of the
                        account are revoked)
  renew-cert            a new TLS certificate from the install's local CA (397 days), then restart nginx
  status                version, every service's state and health, and the certificate's expiry

--dir defaults to the directory above this script's (<install dir>/bin/..).
EOF
}

DIR=""
if [[ "${1:-}" == --dir ]]; then
  [[ -n "${2:-}" ]] || die "--dir needs a value"
  DIR=$2
  shift 2
fi
cmd="${1:-}"
case "${cmd}" in
  "" | -h | --help) usage; exit 0 ;;
esac
shift
DIR="$(realpath -m -- "${DIR:-${HERE}/..}")"
[[ -f "${DIR}/.env" ]] || die "${DIR} holds no install (no .env); pass --dir <install dir>"
EMAIL_RE='^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$'

case "${cmd}" in
  compose)
    dss_compose "$@"
    ;;
  mail)
    [[ $# == 1 && "$1" =~ ${EMAIL_RE} ]] || die "usage: dss.sh mail <address>"
    [[ "$(env_get "${DIR}/.env" DSS_MAILPIT)" == 1 ]] ||
      die "this install mails through a relay (SMTP_HOST in backend.env): the codes are in that mailbox"
    # Mailpit's API (http://mailpit:8025/api/v1), from the backend container: the newest message to <address>.
    dss_compose exec -T backend "${BACKEND_PYTHON}" - "$1" <<'PY'
import json
import sys
import urllib.parse
import urllib.request

address, base = sys.argv[1], "http://mailpit:8025/api/v1"
query = urllib.parse.urlencode({"query": f"to:{address}", "limit": "1"})
with urllib.request.urlopen(f"{base}/search?{query}", timeout=10) as response:
    found = json.load(response).get("messages") or []
if not found:
    print(f"no mail to {address} yet", file=sys.stderr)
    sys.exit(1)
with urllib.request.urlopen(f"{base}/message/{urllib.parse.quote(found[0]['ID'])}", timeout=10) as response:
    message = json.load(response)
print(f"Subject: {message.get('Subject', '')}")
print(f"Date:    {message.get('Date', '')}")
print()
print((message.get("Text") or "").strip())
PY
    ;;
  admin-link)
    [[ $# == 1 && "$1" =~ ${EMAIL_RE} ]] || die "usage: dss.sh admin-link <address>"
    backend_run -m backend.scripts.onprem_admin link --email "$1"
    ;;
  renew-cert)
    [[ $# == 0 ]] || die "usage: dss.sh renew-cert"
    [[ -f "${DIR}/tls/ca.key" ]] ||
      die "this install uses your own certificate: replace tls/fullchain.pem and tls/privkey.pem in place, then run dss.sh compose restart nginx"
    tls_leaf "${DIR}/tls" "$(env_get "${DIR}/.env" FRONTEND_HOST)" "$(env_get "${DIR}/.env" API_HOST)"
    dss_compose restart nginx >&2
    log "new TLS certificate: $(openssl x509 -in "${DIR}/tls/fullchain.pem" -noout -enddate)"
    history_add "${DIR}" "renew-cert"
    ;;
  status)
    [[ $# == 0 ]] || die "usage: dss.sh status"
    printf 'DevSecShield %s in %s (compose project %s)\n' "$(cat "${DIR}/state/VERSION" 2>/dev/null || echo '?')" \
      "${DIR}" "$(env_get "${DIR}/.env" COMPOSE_PROJECT_NAME)"
    printf 'TLS certificate: %s\n' "$(openssl x509 -in "${DIR}/tls/fullchain.pem" -noout -enddate 2>/dev/null || echo 'unreadable')"
    dss_compose ps -a --format 'table {{.Service}}\t{{.State}}\t{{.Health}}\t{{.Status}}'
    ;;
  *) die "unknown command: ${cmd} (see --help)" ;;
esac
