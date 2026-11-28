#!/bin/sh
# Rota para a rede do servidor via gateway; container fica ocioso para testes via "docker compose exec".
# Remove qualquer saída para a internet ou para o host Windows
ip route del default 2>/dev/null || true

set -e
ip route add "${ROUTE_NET}" via "${ROUTE_VIA}" 2>/dev/null || true
exec sleep infinity
