#!/bin/sh
# Modulo 1 - Comunicacao insegura (HTTP sem criptografia).
#
# Mostra que, sem TLS, quem observa a rede le credenciais, cookie de sessao e
# cabecalhos em texto claro. O script sobe o ambiente em modo inseguro, captura
# o trafego com tcpdump enquanto o cliente faz login e acessa uma area
# protegida, e confere que essas informacoes aparecem no pcap.
#
set -eu

if [ "$#" -ne 0 ]; then
    echo "Uso: sh scripts/modulo1.sh" >&2
    exit 2
fi

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
cd "$SCRIPT_DIR/.."
. scripts/module_functions.sh
. clients/tests/sample_data.sh

IFACE="${IFACE:-eth0}"
TOTAL_STEPS=7

LOG_DIR="evidencias/logs"
PCAP="captures/modulo1_http.pcap"

PACKETS="$LOG_DIR/modulo1_pacotes.txt"
CLIENT_LOG="$LOG_DIR/modulo1_cliente.log"
ROUTES="$LOG_DIR/modulo1_rotas.txt"
SUMMARY="$LOG_DIR/modulo1_execucao.log"

CAPTURE_FILTER="tcp port 80"
READ_FILTER="tcp[13] & 8 != 0"


# Verifica se o mesmo cookie recebido no login aparece em uma requisicao posterior.
check_reused_session() {
    SESSION=$(grep -i '^set-cookie: *session_id=' "$PACKETS" | head -n 1 \
        | sed 's/^[^=]*session_id=//; s/[^A-Za-z0-9._-].*//')
    if [ -z "$SESSION" ]; then
        failure "Nenhum Set-Cookie com session_id foi encontrado na captura."
        return 1
    fi
    if ! grep -i '^cookie:' "$PACKETS" | grep -Fq "session_id=$SESSION"; then
        failure "O cookie de sessao nao voltou em nenhuma requisicao capturada."
        return 1
    fi
    success "cookie de sessao capturado e reutilizado pelo cliente."
    VERIFIED_EVIDENCE="${VERIFIED_EVIDENCE}  - Cookie de sessao recebido e reenviado
"
}


main() {
    mkdir -p "$LOG_DIR"
    rm -f "$SUMMARY"

    register_cleanup

    step "Preparando o ambiente"
    prepare_environment

    step "Subindo os containers em modo inseguro (HTTP, firewall aberto)"
    start_environment inseguro aberto http

    step "Iniciando a captura de trafego"
    start_capture "$PCAP" "$CAPTURE_FILTER"

    step "Enviando credenciais ficticias por HTTP"
    execute_client_test /tests/modulo1_http.sh "$CLIENT_LOG"

    step "Encerrando a captura"
    finish_capture

    step "Procurando as informacoes expostas no trafego capturado"
    read_packets "$PCAP" "$PACKETS" "$READ_FILTER"
    require_evidence "$PACKETS" \
        "Corpo do login com usuario e senha" "user=$USER&password=$PASSWORD" \
        "Requisicao POST /login" "POST /login HTTP/1.1" \
        "Cabecalho Host" "Host: $HOST" \
        "Cabecalho Content-Type" "Content-Type: application/x-www-form-urlencoded" \
        "Cookie de sessao na resposta" "Set-Cookie: session_id=" \
        "Requisicao GET /profile" "GET /profile HTTP/1.1"
    check_reused_session

    step "Registrando as evidencias"
    register_routes "$ROUTES" cliente_func gateway app web
    write_summary "$SUMMARY" "Execucao do Modulo 1" "$PCAP" "$PACKETS" "$ROUTES" "$CLIENT_LOG"

    printf '\nModulo 1 concluido com sucesso.\n'
    printf '  Abra no Wireshark: %s\n' "$PCAP"
    printf '  Resumo da execucao: %s\n' "$SUMMARY"
}

main