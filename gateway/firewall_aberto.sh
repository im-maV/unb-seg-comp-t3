#!/bin/sh
# Firewall "aberto": tudo passa. Usado nos Módulos 1 a 3 e no "antes" do Módulo 4.
iptables -F
iptables -X
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
echo "[firewall] modo ABERTO aplicado"
