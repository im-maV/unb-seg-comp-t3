#!/bin/sh
# Uso: scripts/capture.sh <nome> ["filtro bpf"]      (Ctrl+C para parar)
# Ex.:  scripts/capture.sh modulo1_http "tcp port 80"
# O monitor roda no namespace do gateway. Com IFACE=any cada pacote aparece 2x (entra e sai);
# para evitar, use IFACE=eth0 ou IFACE=eth1 (confira com: docker compose exec monitor_sniffer ip -br a).
NOME="${1:?informe o nome da captura}"
FILTRO="${2:-}"
IFACE="${IFACE:-any}"
docker compose exec monitor_sniffer tcpdump -i "$IFACE" -nn -U -w "/captures/${NOME}.pcap" $FILTRO
