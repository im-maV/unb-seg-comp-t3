#!/bin/sh
# Firewall "aberto": tudo passa e nada é registrado. Usado nos Módulos 1 a 3 e no "antes" do Módulo 4.
# Aplicar em runtime: docker exec gateway sh /fw/firewall_aberto.sh
iptables -F
iptables -X
iptables -Z
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
echo "[firewall] modo ABERTO aplicado"
