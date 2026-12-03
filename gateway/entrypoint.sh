#!/bin/sh
# Inicia o registrador de bloqueios (ulogd2), aplica o firewall escolhido em FW_MODE (aberto | seguro)
# e mantém o container vivo.
# Para trocar em runtime: docker exec gateway sh /fw/firewall_seguro.sh   (ou firewall_aberto.sh)

# Remove qualquer saída para a internet ou para o host Windows
ip route del default 2>/dev/null || true

set -e
mkdir -p /var/log/firewall
ulogd -d -c /fw/ulogd.conf
echo "[gateway] ip_forward=$(cat /proc/sys/net/ipv4/ip_forward) | FW_MODE=${FW_MODE} | ulogd2 gravando em /var/log/firewall/bloqueios.log"
sh "/fw/firewall_${FW_MODE}.sh"
exec sleep infinity
