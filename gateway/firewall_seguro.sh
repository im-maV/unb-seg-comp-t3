#!/bin/sh
# PLACEHOLDER - Módulo 4. Política padrão DROP + regras da tabela do relatório.
iptables -F
iptables -X
iptables -P INPUT ACCEPT
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP

# 1) respostas de conexões já autorizadas
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# TODO: regras da equipe (exemplos)
# iptables -A FORWARD -s 172.20.0.0/24 -d 172.21.0.10 -p tcp --dport 443 -j ACCEPT
# iptables -A FORWARD -s 172.20.0.20   -d 172.21.0.10 -p tcp --dport 8443 -j ACCEPT
# iptables -A FORWARD -p tcp --dport 8443 -j LOG --log-prefix "FW-BLOQ-ADMIN: "
# iptables -A FORWARD -p tcp --dport 22   -j LOG --log-prefix "FW-BLOQ-SSH: "
# iptables -A FORWARD -s 172.21.0.0/24 -d 172.20.0.0/24 -j DROP   # servidor não inicia conexões

# Log de tudo que cair na política padrão
iptables -A FORWARD -j LOG --log-prefix "FW-DROP: " --log-level 4
echo "[firewall] modo SEGURO aplicado (esqueleto)"
