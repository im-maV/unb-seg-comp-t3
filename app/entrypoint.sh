#!/bin/sh
# Remove a rota padrão (isolamento), cria/popula o banco, descarta NET_ADMIN e inicia o uvicorn.
set -e
ip route del default 2>/dev/null || true
python seed.py
exec setpriv --bounding-set=-net_admin uvicorn main:app --host 0.0.0.0 --port 8000
