#!/bin/sh
# Remove a rota padrão (isolamento), adiciona a rota de volta às estações via gateway,
# cria/popula o banco, descarta NET_ADMIN e inicia o uvicorn.
set -e
ip route del default 2>/dev/null || true
if [ -n "${ROUTE_NET}" ]; then
    ip route add "${ROUTE_NET}" via "${ROUTE_VIA}" 2>/dev/null || true
fi
python seed.py
exec setpriv --bounding-set=-net_admin uvicorn main:app --host 0.0.0.0 --port 8000
