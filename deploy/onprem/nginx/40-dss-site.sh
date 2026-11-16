#!/bin/sh
# Run by the nginx image entrypoint (/docker-entrypoint.d) before nginx starts: renders the site configuration from
# /etc/dss-nginx/https.conf.template into /etc/nginx/conf.d/default.conf. On-prem, TLS is mandatory: without both
# certificate files (install.sh writes tls/fullchain.pem and tls/privkey.pem) nginx does not start.
set -eu
certs=/etc/nginx/certs
if [ ! -s "$certs/fullchain.pem" ] || [ ! -s "$certs/privkey.pem" ]; then
  echo "40-dss-site.sh: $certs/fullchain.pem and $certs/privkey.pem are required (the install's tls/ directory)" >&2
  exit 1
fi
: "${FRONTEND_HOST:?FRONTEND_HOST is not set}"
: "${API_HOST:?API_HOST is not set}"
HTTPS_PORT="${HTTPS_PORT:-443}"
case "$HTTPS_PORT" in
'' | *[!0-9]*)
  echo "40-dss-site.sh: HTTPS_PORT '$HTTPS_PORT' is not a port number" >&2
  exit 1
  ;;
esac
# The port the browser uses for HTTPS, in the HTTP -> HTTPS redirect (none for 443).
if [ "$HTTPS_PORT" = 443 ]; then DSS_HTTPS_SUFFIX=""; else DSS_HTTPS_SUFFIX=":$HTTPS_PORT"; fi
export DSS_HTTPS_SUFFIX
# Scan-node client certificates (mTLS) on the API host when their CA is mounted next to the server certificate.
DSS_NODE_MTLS=""
if [ -s "$certs/node-client-ca.pem" ]; then
  DSS_NODE_MTLS="ssl_client_certificate $certs/node-client-ca.pem; ssl_verify_client optional; ssl_verify_depth 2;"
fi
export DSS_NODE_MTLS
# shellcheck disable=SC2016 # the variable list is for envsubst, not the shell
envsubst '${FRONTEND_HOST} ${API_HOST} ${DSS_HTTPS_SUFFIX} ${DSS_NODE_MTLS}' </etc/dss-nginx/https.conf.template \
  >/etc/nginx/conf.d/default.conf
echo "40-dss-site.sh: serving https://${FRONTEND_HOST}${DSS_HTTPS_SUFFIX} and https://${API_HOST}${DSS_HTTPS_SUFFIX}${DSS_NODE_MTLS:+ (scan-node client certificates checked)}"
