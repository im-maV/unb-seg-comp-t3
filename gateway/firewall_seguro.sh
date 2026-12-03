#!/bin/sh
# Módulo 4 - Firewall do gateway: política padrão DROP e só as conexões de que o portal precisa.
#
# Política de segurança (hipotética) do Portal de RH:
#   P1 negação por padrão: o que não está liberado abaixo é descartado e registrado;
#   P2 o portal é acessado só por HTTPS (443); a porta 80 fica aberta só para o Nginx redirecionar ao HTTPS;
#   P3 a porta administrativa 8443 é exclusiva da estação do RH; as outras estações são recusadas (REJECT);
#   P4 o backend (FastAPI em 172.21.0.11:8000) só fala com o Nginx: nenhuma estação o acessa direto
#      (isso contornaria o TLS e a restrição de IP do Nginx, e permitiria falsificar o X-Real-IP);
#   P5 servidores não iniciam conexões com as estações (contém um servidor comprometido: shell reverso);
#   P6 anti-spoofing: cada interface só aceita origens da própria sub-rede;
#   P7 o gateway não expõe serviços: aceita só ping das redes internas;
#   P8 ping das estações ao servidor web é liberado para diagnóstico, com limite de taxa.
#
# Cada regra leva um comentário "Rnn: descrição". O "python3 -m lab modulo4" lê as regras aplicadas
# (iptables-save -c) e monta a tabela de regras do relatório a partir delas, com os contadores.
#
# Registro de bloqueios: as regras de bloqueio enviam o pacote ao NFLOG (grupo 1) antes de descartá-lo;
# o ulogd2 grava em /var/log/firewall/bloqueios.log (ver gateway/ulogd.conf).
#
# Aplicar em runtime: docker exec gateway sh /fw/firewall_seguro.sh
set -e

CLIENTES=172.20.0.0/24
SERVIDORES=172.21.0.0/24
WEB=172.21.0.10
APP=172.21.0.11
ESTACAO_RH=172.20.0.20
GRUPO_NFLOG=1

# Interface ligada a cada rede (o Docker não garante a ordem eth0/eth1).
interface_de() {
    ip -o -4 addr show | awk -v ip="$1" '{ split($4, a, "/"); if (a[1] == ip) { split($2, b, "@"); print b[1] } }'
}
IF_CLIENTES=$(interface_de 172.20.0.2)
IF_SERVIDORES=$(interface_de 172.21.0.2)
if [ -z "$IF_CLIENTES" ] || [ -z "$IF_SERVIDORES" ]; then
    echo "[firewall] ERRO: interfaces do gateway não encontradas" >&2
    exit 1
fi

# permitir CADEIA "Rnn: descrição" <critérios...>
permitir() {
    cadeia=$1; comentario=$2; shift 2
    iptables -A "$cadeia" "$@" -m comment --comment "$comentario" -j ACCEPT
}

# registrar CADEIA "Rnn: descrição" PREFIXO <critérios...>   (só registra; quem descarta é a política padrão)
registrar() {
    cadeia=$1; comentario=$2; prefixo=$3; shift 3
    iptables -A "$cadeia" "$@" -m comment --comment "$comentario" \
        -j NFLOG --nflog-group "$GRUPO_NFLOG" --nflog-prefix "$prefixo"
}

# bloquear CADEIA "Rnn: descrição" PREFIXO DROP|REJECT <critérios...>   (registra e bloqueia)
bloquear() {
    cadeia=$1; comentario=$2; prefixo=$3; acao=$4; shift 4
    registrar "$cadeia" "$comentario" "$prefixo" "$@"
    if [ "$acao" = REJECT ]; then
        iptables -A "$cadeia" "$@" -m comment --comment "$comentario" -j REJECT --reject-with icmp-admin-prohibited
    else
        iptables -A "$cadeia" "$@" -m comment --comment "$comentario" -j DROP
    fi
}

# Estado inicial: sem regras, contadores zerados e tudo bloqueado por padrão (P1).
iptables -F
iptables -X
iptables -Z
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT   # o gateway só origina respostas e mensagens ICMP de erro (REJECT)

# ---------------- FORWARD: tráfego que atravessa o gateway ----------------
bloquear FORWARD "R01: anti-spoofing: origem fora da rede de clientes" "FW-BLOQ-SPOOF:" DROP \
    -i "$IF_CLIENTES" ! -s "$CLIENTES"
bloquear FORWARD "R01: anti-spoofing: origem fora da rede de servidores" "FW-BLOQ-SPOOF:" DROP \
    -i "$IF_SERVIDORES" ! -s "$SERVIDORES"
permitir FORWARD "R02: respostas de conexões já autorizadas" \
    -m conntrack --ctstate ESTABLISHED,RELATED
bloquear FORWARD "R03: pacotes inválidos (fora de qualquer conexão)" "FW-BLOQ-INVALIDO:" DROP \
    -m conntrack --ctstate INVALID
permitir FORWARD "R04: portal em HTTPS para todas as estações" \
    -s "$CLIENTES" -d "$WEB" -p tcp --dport 443 --syn -m conntrack --ctstate NEW
permitir FORWARD "R05: HTTP só para o redirecionamento 301 ao HTTPS" \
    -s "$CLIENTES" -d "$WEB" -p tcp --dport 80 --syn -m conntrack --ctstate NEW
permitir FORWARD "R06: porta administrativa só da estação do RH" \
    -s "$ESTACAO_RH" -d "$WEB" -p tcp --dport 8443 --syn -m conntrack --ctstate NEW
bloquear FORWARD "R07: porta administrativa negada às demais estações" "FW-BLOQ-ADMIN:" REJECT \
    -s "$CLIENTES" -d "$WEB" -p tcp --dport 8443
bloquear FORWARD "R08: backend inacessível às estações (só o Nginx o acessa)" "FW-BLOQ-BACKEND:" DROP \
    -s "$CLIENTES" -d "$APP"
permitir FORWARD "R09: ping de diagnóstico ao servidor web (até 5/s)" \
    -s "$CLIENTES" -d "$WEB" -p icmp --icmp-type echo-request -m limit --limit 5/second --limit-burst 10
bloquear FORWARD "R10: servidores não iniciam conexões com as estações" "FW-BLOQ-SERVIDOR:" DROP \
    -s "$SERVIDORES" -d "$CLIENTES" -m conntrack --ctstate NEW
registrar FORWARD "R11: qualquer outro tráfego (política padrão DROP)" "FW-BLOQ-PADRAO:"

# ---------------- INPUT: tráfego destinado ao próprio gateway ----------------
permitir INPUT "R12: loopback do gateway" -i lo
permitir INPUT "R13: respostas de conexões do próprio gateway" -m conntrack --ctstate ESTABLISHED,RELATED
permitir INPUT "R14: ping ao gateway a partir das redes internas (até 5/s)" \
    -s "$CLIENTES" -p icmp --icmp-type echo-request -m limit --limit 5/second --limit-burst 10
permitir INPUT "R14: ping ao gateway a partir das redes internas (até 5/s)" \
    -s "$SERVIDORES" -p icmp --icmp-type echo-request -m limit --limit 5/second --limit-burst 10
registrar INPUT "R15: qualquer outro acesso ao gateway (política padrão DROP)" "FW-BLOQ-GATEWAY:"

if pgrep -x ulogd >/dev/null 2>&1; then
    registro="bloqueios em /var/log/firewall/bloqueios.log"
else
    registro="AVISO: ulogd2 não está rodando, os bloqueios não serão gravados"
fi
echo "[firewall] modo SEGURO aplicado: clientes=$IF_CLIENTES servidores=$IF_SERVIDORES | $registro"
