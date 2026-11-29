#!/bin/sh
set -eu

# Credenciais ficticias: esta rota existe somente para demonstrar HTTP em claro.
curl --fail --show-error --silent --max-time 5 \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data 'usuario=aluna.demo&senha=SenhaFicticia-2026' \
    http://rh.empresa.local/demo/login
printf '\n'
