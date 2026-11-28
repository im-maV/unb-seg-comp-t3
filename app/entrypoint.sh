#!/bin/sh
# Remove a rota padrão (isolamento), descarta a capacidade NET_ADMIN e inicia o uvicorn.
set -e
ip route del default 2>/dev/null || true
exec setpriv --bounding-set=-net_admin uvicorn main:app --host 0.0.0.0 --port 8000
