#!/bin/sh
# Rota de volta para a rede de clientes via gateway, escolhe o modo (http|https) e inicia o Nginx.

# Remove qualquer saída para a internet ou para o host Windows
ip route del default


set -e
ip route add "${ROUTE_NET}" via "${ROUTE_VIA}" 2>/dev/null || true
cp "/etc/nginx/modes/${NGINX_MODE}.conf" /etc/nginx/conf.d/default.conf
echo "[web] NGINX_MODE=${NGINX_MODE}"
exec nginx -g 'daemon off;'
