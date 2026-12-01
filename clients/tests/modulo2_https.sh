#!/bin/sh
# Módulo 2: HTTPS e validação de certificado
# curl --cacert /certs/ca.crt https://rh.empresa.local/login
set -eu

# A CA local valida o servidor; o cookie jar reenvia a sessao pela conexao TLS.
. /tests/sample_data.sh

COOKIE_JAR=$(mktemp)
trap 'rm -f "$COOKIE_JAR"' EXIT

curl --fail --show-error --silent --max-time 5 \
    --cacert /certs/ca.crt \
    --cookie-jar "$COOKIE_JAR" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data "user=$USER&password=$PASSWORD" \
    "https://$HOST/login"
printf '\n'

curl --fail --show-error --silent --max-time 5 \
    --cacert /certs/ca.crt \
    --cookie "$COOKIE_JAR" \
    "https://$HOST/profile"
printf '\n'
