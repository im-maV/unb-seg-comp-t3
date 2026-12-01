#!/bin/sh
# Modulo 1 - Comunicacao insegura (HTTP sem criptografia).
# OBS: Credenciais fictícias.
set -eu

. /tests/sample_data.sh

# Cria um arquivo temporário para armazenar os cookies recebidos pelo servidor.
COOKIE_JAR=$(mktemp)
trap 'rm -f "$COOKIE_JAR"' EXIT

# Faz o login via POST em /login, enviando usuário e senha.
curl --fail --show-error --silent --max-time 5 \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --cookie-jar "$COOKIE_JAR" \
    --data "user=$USER&password=$PASSWORD" \
    "http://$HOST/login"
printf '\n'

# Acessa /profile reenviando o cookie recebido no login.
curl --fail --show-error --silent --max-time 5 \
    --cookie "$COOKIE_JAR" \
"http://$HOST/profile"
printf '\n'