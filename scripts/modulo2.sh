#!/bin/sh
# Modulo 2 - HTTPS/TLS. Requer as evidencias HTTP do Modulo 1.
set -eu

if [ "$#" -ne 0 ]; then
    echo "Uso: sh scripts/modulo2.sh" >&2
    exit 2
fi

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
cd "$SCRIPT_DIR/.."
. scripts/module_functions.sh
. clients/tests/sample_data.sh

IFACE="${IFACE:-eth0}"
TOTAL_STEPS=8

HTTPS_PCAP="captures/sniffer_https.pcap"
HTTPS_CAPTURE_LOG="evidencias/logs/sniffer_https_capture.log"
HTTPS_CLIENT_LOG="evidencias/logs/sniffer_https_client.log"
HTTPS_PACKETS="evidencias/logs/modulo2_pacotes.txt"
HTTPS_SUMMARY="evidencias/logs/modulo2_execucao.log"

ensure_certificates() {
    if [ -f certs/ca.crt ] && [ -f certs/server.crt ] && [ -f certs/server.key ]; then
        return 0
    fi

    if [ -f certs/ca.crt ] || [ -f certs/ca.key ] || \
        [ -f certs/server.crt ] || [ -f certs/server.key ]; then
        failure "Conjunto de certificados incompleto em certs/. Revise-o antes de continuar."
        return 1
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        failure "OpenSSL e necessario para gerar os certificados de laboratorio."
        return 1
    fi

    info "Certificados ausentes; gerando certificados de laboratorio..."
    sh scripts/gen_certs.sh
}

require_http_evidence() {
    for REQUIRED_FILE in \
        captures/modulo1_http.pcap \
        evidencias/logs/modulo1_pacotes.txt \
        evidencias/logs/modulo1_execucao.log
    do
        if [ ! -s "$REQUIRED_FILE" ]; then
            failure "Evidencia HTTP ausente: $REQUIRED_FILE. Execute sh scripts/modulo1.sh primeiro."
            return 1
        fi
    done

    if ! grep -Fxq 'Resultado: sucesso' evidencias/logs/modulo1_execucao.log; then
        failure "O resumo do Modulo 1 nao registra uma execucao bem-sucedida."
        return 1
    fi

    HTTP_HASH=$(sed -n 's/^SHA-256 do PCAP: //p' evidencias/logs/modulo1_execucao.log)
    if [ -z "$HTTP_HASH" ] || [ "$HTTP_HASH" != "$(file_hash captures/modulo1_http.pcap)" ]; then
        failure "A captura HTTP nao corresponde ao resumo do Modulo 1. Revise as evidencias antes de continuar."
        return 1
    fi
}

check_https_client() {
    if ! grep -Fq '"authenticated":true' "$HTTPS_CLIENT_LOG"; then
        failure "O teste HTTPS nao confirmou o acesso autenticado ao perfil."
        return 1
    fi
}

write_summary() {
    {
        printf 'Execucao do Modulo 2\n'
        printf 'Gerada em: %s\n' "$(now)"
        printf 'Resultado: sucesso\n'
        printf 'PCAP: %s (%s pacotes)\n' "$HTTPS_PCAP" "$PACKET_COUNT"
        printf 'SHA-256 do PCAP: %s\n' "$(file_hash "$HTTPS_PCAP")"
        printf 'Arquivos gerados:\n'
        printf '  - %s\n  - %s\n  - %s\n' \
            "$HTTPS_PACKETS" "$HTTPS_CLIENT_LOG" "$HTTPS_CAPTURE_LOG"
    } > "$HTTPS_SUMMARY"
    success "resumo gravado em $HTTPS_SUMMARY"
}

main() {
    mkdir -p evidencias/logs

    register_cleanup
    ensure_certificates

    step "Preparando o ambiente"
    prepare_environment

    step "Verificando as evidencias existentes do Modulo 1"
    require_http_evidence

    : > "$HTTPS_CAPTURE_LOG"
    : > "$HTTPS_CLIENT_LOG"

    step "Configurando o ambiente HTTPS"
    start_environment inseguro aberto https

    step "Iniciando a captura HTTPS"
    start_capture "$HTTPS_PCAP" "tcp port 443"

    step "Executando o teste HTTPS"
    # TODO: registrar sujeito, emissor, SAN, validade, fingerprint e validacao da CA/hostname.
    execute_client_test /tests/modulo2_https.sh "$HTTPS_CLIENT_LOG"
    check_https_client

    step "Encerrando a captura HTTPS"
    finish_capture
    printf '%s\n' "$CAPTURE_LOG" > "$HTTPS_CAPTURE_LOG"

    step "Lendo a captura HTTPS"
    read_packets "$HTTPS_PCAP" "$HTTPS_PACKETS" "tcp[13] & 8 != 0"
    # TODO: analisar o handshake TLS e registrar a versao e a cifra negociadas.
    write_summary

    step "Comparando as evidencias existentes"
    # TODO: explicar metadados visiveis do TLS, como SNI/ALPN, frente ao conteudo cifrado.
    sh scripts/compare.sh
    printf '\nBase HTTPS executada; comparativo gerado sem repetir o Modulo 1.\n'
    printf '  Resumo HTTPS: %s\n' "$HTTPS_SUMMARY"
}

main
