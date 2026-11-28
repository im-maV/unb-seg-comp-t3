#!/bin/sh
# Aplica o firewall escolhido em FW_MODE (aberto | seguro) e mantém o container vivo.
# Para trocar em runtime: docker compose exec gateway sh /fw/firewall_seguro.sh

# Remove qualquer saída para a internet ou para o host Windows
ip route del default


set -e
echo "[gateway] ip_forward=$(cat /proc/sys/net/ipv4/ip_forward) | FW_MODE=${FW_MODE}"
sh "/fw/firewall_${FW_MODE}.sh"
exec sleep infinity
