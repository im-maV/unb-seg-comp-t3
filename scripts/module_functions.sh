# Funcoes compartilhadas pelos modulos. Carregado com ".", nao executado diretamente.
# Silencia o progresso do Docker; so os erros aparecem.
export BUILDKIT_PROGRESS=quiet

# Envolve "docker compose" em toda a execucao do projeto.
compose() {
    MSYS_NO_PATHCONV=1 docker compose --progress quiet "$@"
}

# Mensagens

STEP_NUMBER=0

step()     { STEP_NUMBER=$((STEP_NUMBER + 1)); printf '\n[%s/%s] %s\n' "$STEP_NUMBER" "$TOTAL_STEPS" "$1"; }
info()     { printf '         %s\n' "$1"; }
success()  { printf '  [ok]   %s\n' "$1"; }
warning()  { printf '  [!]    %s\n' "$1"; }
failure()  { printf '  [ERRO] %s\n' "$1" >&2; }

now() { date '+%Y-%m-%d %H:%M:%S'; }

# Retorna o SHA-256 do arquivo.
file_hash() {
    if [ ! -f "$1" ]; then
        printf 'arquivo ausente'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        printf 'indisponivel'
    fi
}

# Preparacao do ambiente

prepare_environment() {
    if [ ! -f .env ]; then
        cp .env.example .env
        warning "Arquivo .env criado a partir de .env.example; revise os valores antes dos outros modulos."
    fi

    # Evita que o Docker crie as pastas como root.
    mkdir -p captures evidencias/logs

    # Docker Desktop nao suporta plenamente o isolamento das redes internas.
    if [ -z "${DOCKER_INTERNAL_NETWORKS:-}" ]; then
        if ! DOCKER_OS=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null); then
            failure "Não é possível conectar ao Docker. Ele esta em execucao?"
            return 1
        fi
        case "$DOCKER_OS" in
            *"Docker Desktop"*) DOCKER_INTERNAL_NETWORKS=false ;;
            *) DOCKER_INTERNAL_NETWORKS=true ;;
        esac
    fi
    case "$DOCKER_INTERNAL_NETWORKS" in
        true)  info "Redes internas isoladas (sem acesso externo)." ;;
        false) warning "Redes sem isolamento total (limitacao do Docker Desktop); registrar no relatorio." ;;
        *)
            failure "DOCKER_INTERNAL_NETWORKS deve ser true ou false (valor atual: $DOCKER_INTERNAL_NETWORKS)."
            return 1
            ;;
    esac
    export DOCKER_INTERNAL_NETWORKS
}

# Inicia os containers com os modos informados.
start_environment() {
    if ! OUTPUT=$(
        MODE=$1
        FW_MODE=$2
        NGINX_MODE=$3
        export MODE FW_MODE NGINX_MODE
        compose up -d --build 2>&1
    ); then
        failure "docker compose up falhou:"
        printf '%s\n' "$OUTPUT" >&2
        return 1
    fi
    success "containers em execucao (modo=$1, firewall=$2, nginx=$3)"
}

# Captura de trafego

CAPTURE_ID=
CAPTURE_STARTED=0
PACKET_COUNT=0

# Para a captura pendente ao interromper o script.
stop_pending_capture() {
    if [ "$CAPTURE_STARTED" -eq 1 ] && [ -n "$CAPTURE_ID" ]; then
        docker stop "$CAPTURE_ID" >/dev/null 2>&1 || true
        docker rm "$CAPTURE_ID" >/dev/null 2>&1 || true
        CAPTURE_STARTED=0
    fi
}

# Configura a limpeza ao finalizar ou receber um sinal.
register_cleanup() {
    trap stop_pending_capture EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# Inicia o tcpdump em segundo plano.
start_capture() {
    CAPTURE_ID=$(compose run -d --no-deps monitor_sniffer tcpdump -i "$IFACE" -nn -U \
        -w "/$1" "$2")
    CAPTURE_STARTED=1

    # Aguarda o tcpdump ficar pronto.
    attempt=0
    while [ "$attempt" -lt 100 ]; do
        CAPTURE_LOG=$(docker logs "$CAPTURE_ID" 2>&1 || true)
        if printf '%s' "$CAPTURE_LOG" | grep -Fq 'listening on'; then
            success "tcpdump escutando em $IFACE (filtro: $2)"
            return 0
        fi
        sleep 0.1
        attempt=$((attempt + 1))
    done

    failure "O tcpdump nao iniciou em 10 s. Saida do container:"
    printf '%s\n' "$CAPTURE_LOG" >&2
    return 1
}

# Para o tcpdump e verifica se houve pacotes capturados.
finish_capture() {
    sleep 1
    docker stop -t 5 "$CAPTURE_ID" >/dev/null
    docker wait "$CAPTURE_ID" >/dev/null
    CAPTURE_LOG=$(docker logs "$CAPTURE_ID" 2>&1)

    PACKET_SUMMARY=$(printf '%s\n' "$CAPTURE_LOG" | grep -E '[1-9][0-9]* packets? captured' | tail -n 1)
    if [ -z "$PACKET_SUMMARY" ]; then
        failure "O tcpdump terminou sem capturar pacotes. Saida do container:"
        printf '%s\n' "$CAPTURE_LOG" >&2
        return 1
    fi
    PACKET_COUNT=${PACKET_SUMMARY%% packet*}

    docker rm "$CAPTURE_ID" >/dev/null
    CAPTURE_STARTED=0
    # Remove os traps depois da captura encerrada.
    trap - EXIT HUP INT TERM
    success "captura encerrada: $PACKET_COUNT pacotes"
}

# Teste no cliente e leitura da evidencia

# Executa um teste no cliente e salva a saida no log.
execute_client_test() {
    if OUTPUT=$(compose exec -T cliente_func sh "$1" 2>&1); then
        STATUS=0
    else
        STATUS=$?
    fi
    printf '%s\n' "$OUTPUT" > "$2"

    if [ "$STATUS" -ne 0 ]; then
        failure "O teste do cliente falhou (codigo $STATUS):"
        printf '%s\n' "$OUTPUT" >&2
        return "$STATUS"
    fi
    success "teste executado no cliente (resposta do servidor abaixo)"
    printf '%s\n' "$OUTPUT" | sed 's/^/         | /'
}

# Converte o pcap em texto legivel.
read_packets() {
    if ! compose exec -T monitor_sniffer tcpdump -nn -A -r "/$1" "$3" \
        > "$2" 2> "$2.err"; then
        failure "Nao foi possivel ler $1:"
        cat "$2.err" >&2
        return 1
    fi
    rm -f "$2.err"
    success "pacotes com dados salvos em $2"
}

# Confere as evidencias esperadas no arquivo de pacotes.
require_evidence() {
    FILE=$1
    shift
    if [ "$#" -eq 0 ] || [ $(( $# % 2 )) -ne 0 ]; then
        failure "require_evidence requer pares de rotulo e texto esperado."
        return 2
    fi
    MISSING_COUNT=0
    VERIFIED_EVIDENCE=
    while [ "$#" -gt 0 ]; do
        LABEL=$1
        TEXT=$2
        shift 2
        if grep -Fiq -- "$TEXT" "$FILE"; then
            success "evidencia confirmada: $LABEL"
            VERIFIED_EVIDENCE="${VERIFIED_EVIDENCE}  - ${LABEL}
"
        else
            failure "evidencia ausente na captura: $LABEL"
            MISSING_COUNT=$((MISSING_COUNT + 1))
        fi
    done

    if [ "$MISSING_COUNT" -gt 0 ]; then
        info "Se faltam varios itens, confira IFACE (atual: $IFACE) e o log do cliente."
        return 1
    fi
}

# Registro das evidencias

# Guarda o estado dos containers e suas rotas.
register_routes() {
    DESTINATION=$1
    shift
    {
        printf 'Estado do ambiente (gerado em %s)\n' "$(now)"
        printf '\n=== docker compose ps ===\n'
        compose ps
        for SERVICE in "$@"; do
            printf '\n=== %s: ip route ===\n' "$SERVICE"
            compose exec -T "$SERVICE" ip route 2>&1 \
                || printf '(comando ip indisponivel neste container)\n'
        done
    } > "$DESTINATION"
    success "rotas registradas em $DESTINATION"
}

# Escreve o resumo da execucao.
write_summary() {
    {
        printf '%s\n' "$2"
        printf 'Gerada em: %s\n' "$(now)"
        printf 'Resultado: sucesso\n'
        printf 'Redes internas (isolamento): %s\n' "$DOCKER_INTERNAL_NETWORKS"
        printf 'PCAP: %s (%s pacotes)\n' "$3" "$PACKET_COUNT"
        printf 'SHA-256 do PCAP: %s\n' "$(file_hash "$3")"
        printf 'Evidencias verificadas no trafego:\n%s' "$VERIFIED_EVIDENCE"
        printf 'Arquivos gerados:\n  - %s\n  - %s\n  - %s\n' "$4" "$5" "$6"
    } > "$1"
    success "resumo gravado em $1"
}