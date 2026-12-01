#!/bin/sh
# Compara evidencias HTTP e HTTPS; nao executa testes nem captura trafego.
set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
cd "$SCRIPT_DIR/.."
. scripts/module_functions.sh
. clients/tests/sample_data.sh

HTTP_PCAP="captures/modulo1_http.pcap"
HTTPS_PCAP="captures/sniffer_https.pcap"
HTTP_PACKETS="evidencias/logs/modulo1_pacotes.txt"
HTTPS_PACKETS="evidencias/logs/modulo2_pacotes.txt"
HTTP_SUMMARY="evidencias/logs/modulo1_execucao.log"
HTTPS_SUMMARY="evidencias/logs/modulo2_execucao.log"
HTTPS_CAPTURE_LOG="evidencias/logs/sniffer_https_capture.log"
HTTPS_CLIENT_LOG="evidencias/logs/sniffer_https_client.log"
REPORT_FILE="evidencias/compare_http_https.txt"

require_file() {
    if [ ! -s "$1" ]; then
        failure "Evidencia ausente ou vazia: $1"
        return 1
    fi
}

verify_pcap_hash() {
    SUMMARY=$1
    PCAP=$2
    RECORDED_HASH=$(sed -n 's/^SHA-256 do PCAP: //p' "$SUMMARY")
    ACTUAL_HASH=$(file_hash "$PCAP")
    if [ -z "$RECORDED_HASH" ] || [ "$RECORDED_HASH" != "$ACTUAL_HASH" ]; then
        failure "O hash de $PCAP nao corresponde ao resumo de sua execucao."
        return 1
    fi
}

require_file "$HTTP_PCAP"
require_file "$HTTPS_PCAP"
require_file "$HTTP_PACKETS"
require_file "$HTTPS_PACKETS"
require_file "$HTTP_SUMMARY"
require_file "$HTTPS_CAPTURE_LOG"
require_file "$HTTPS_CLIENT_LOG"

if ! grep -Fxq 'Resultado: sucesso' "$HTTP_SUMMARY"; then
    failure "O resumo $HTTP_SUMMARY nao registra uma execucao bem-sucedida."
    exit 1
fi

verify_pcap_hash "$HTTP_SUMMARY" "$HTTP_PCAP"

HTTPS_SUMMARY_STATUS="Resumo da execucao HTTPS ausente; hash do PCAP nao vinculado a um resumo."
if [ -s "$HTTPS_SUMMARY" ]; then
    if ! grep -Fxq 'Resultado: sucesso' "$HTTPS_SUMMARY"; then
        failure "O resumo $HTTPS_SUMMARY nao registra uma execucao bem-sucedida."
        exit 1
    fi
    verify_pcap_hash "$HTTPS_SUMMARY" "$HTTPS_PCAP"
    HTTPS_SUMMARY_STATUS="Hash do PCAP HTTPS confere com o resumo."
fi

for EXPECTED in \
    "user=$USER&password=$PASSWORD" \
    'Set-Cookie: session_id='
do
    if ! grep -Fiq "$EXPECTED" "$HTTP_PACKETS"; then
        failure "Evidencia HTTP em texto claro ausente: $EXPECTED"
        exit 1
    fi
done

SESSION=$(grep -i 'Set-Cookie: session_id=' "$HTTP_PACKETS" | head -n 1 \
    | sed 's/.*session_id=//; s/[;[:space:]].*//')
if [ -z "$SESSION" ] || ! grep -Fiq "Cookie: session_id=$SESSION" "$HTTP_PACKETS"; then
    failure "O cookie de sessao nao foi encontrado na resposta HTTP e na requisicao subsequente."
    exit 1
fi

for PLAINTEXT in "$USER" "$PASSWORD" "$SESSION"; do
    if grep -Fqi "$PLAINTEXT" "$HTTPS_PACKETS"; then
        failure "Um valor sensivel foi encontrado em claro na leitura da captura HTTPS."
        exit 1
    fi
done

if ! grep -Fq '"authenticated":true' "$HTTPS_CLIENT_LOG"; then
    failure "O log HTTPS nao confirma o acesso autenticado ao perfil."
    exit 1
fi

HTTP_PACKET_COUNT=$(sed -n 's/.*(\([0-9][0-9]*\) .*)/\1/p' "$HTTP_SUMMARY")
if [ -s "$HTTPS_SUMMARY" ]; then
    HTTPS_PACKET_COUNT=$(sed -n 's/.*(\([0-9][0-9]*\) .*)/\1/p' "$HTTPS_SUMMARY")
else
    HTTPS_PACKET_COUNT=$(grep -E '^[0-9]+ packets captured' "$HTTPS_CAPTURE_LOG" \
        | tail -n 1 | cut -d' ' -f1)
fi
COMPARISON_STATUS="Base comparativa; analise de handshake, certificado e metadados TLS pendente."

mkdir -p evidencias
{
    printf 'Comparativo HTTP vs HTTPS\n'
    printf 'Gerado em: %s\n\n' "$(now)"
    printf 'Status: %s\n\n' "$COMPARISON_STATUS"
    printf '=== HTTP sem criptografia ===\n'
    printf 'PCAP: %s (%s pacotes)\n' "$HTTP_PCAP" "${HTTP_PACKET_COUNT:-nao registrado}"
    printf 'SHA-256: %s\n' "$(file_hash "$HTTP_PCAP")"
    printf 'Credenciais ficticias em texto claro: encontradas\n'
    printf 'Cookie de sessao recebido e reenviado em texto claro: encontrado\n\n'
    printf '=== HTTPS com TLS ===\n'
    printf 'PCAP: %s (%s pacotes)\n' "$HTTPS_PCAP" "${HTTPS_PACKET_COUNT:-nao registrado}"
    printf 'SHA-256: %s\n' "$(file_hash "$HTTPS_PCAP")"
    printf 'Credenciais e cookie em texto claro: nao encontrados\n'
    printf '%s\n' "$HTTPS_SUMMARY_STATUS"
    printf 'Cliente HTTPS autenticado: confirmado\n'
    printf '\nLeituras derivadas dos PCAPs:\n  - %s\n  - %s\n' "$HTTP_PACKETS" "$HTTPS_PACKETS"
} > "$REPORT_FILE"

success "comparativo gerado a partir das evidencias existentes: $REPORT_FILE ($COMPARISON_STATUS)"
