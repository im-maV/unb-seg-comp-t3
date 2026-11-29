#!/bin/sh
set -eu

compose() {
    MSYS_NO_PATHCONV=1 docker compose "$@"
}

if [ ! -f .env ]; then
    cp .env.example .env
    echo "Arquivo .env criado a partir de .env.example; revise os valores antes dos outros modulos."
fi

if [ -z "${DOCKER_INTERNAL_NETWORKS:-}" ]; then
    if ! DOCKER_OS=$(docker info --format '{{.OperatingSystem}}'); then
        echo "Nao foi possivel identificar o Docker Engine. Verifique se ele esta em execucao." >&2
        exit 1
    fi
    case "$DOCKER_OS" in
        *"Docker Desktop"*) DOCKER_INTERNAL_NETWORKS=false ;;
        *) DOCKER_INTERNAL_NETWORKS=true ;;
    esac
fi
case "$DOCKER_INTERNAL_NETWORKS" in
    true|false) export DOCKER_INTERNAL_NETWORKS ;;
    *)
        echo "DOCKER_INTERNAL_NETWORKS deve ser true ou false." >&2
        exit 1
        ;;
esac

IFACE="${IFACE:-eth0}"
CAPTURE_FILE="captures/modulo1_http.pcap"
CAPTURE_ID=
CAPTURE_STARTED=0

stop_capture() {
    if [ "$CAPTURE_STARTED" -eq 1 ] && [ -n "$CAPTURE_ID" ]; then
        docker stop "$CAPTURE_ID" >/dev/null 2>&1 || true
        docker rm "$CAPTURE_ID" >/dev/null 2>&1 || true
        CAPTURE_STARTED=0
    fi
}
trap stop_capture EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

MODO=inseguro FW_MODE=aberto NGINX_MODE=http compose up -d --build

CAPTURE_ID=$(compose run -d --no-deps monitor_sniffer tcpdump -i "$IFACE" -nn -U -c 2 \
    -w "/$CAPTURE_FILE" "tcp port 80 and (tcp[13] & 8 != 0)")
CAPTURE_STARTED=1
i=0
while [ "$i" -lt 100 ]; do
    CAPTURE_LOG=$(docker logs "$CAPTURE_ID" 2>&1 || true)
    printf '%s' "$CAPTURE_LOG" | grep -Fq 'listening on' && break
    sleep 0.1
    i=$((i + 1))
done
printf '%s' "$CAPTURE_LOG" | grep -Fq 'listening on' || {
    echo "Tempo esgotado aguardando o inicio do tcpdump." >&2
    exit 1
}

echo "Enviando credenciais ficticias por HTTP..."
compose exec -T cliente_func sh /tests/modulo1_http.sh
i=0
while [ "$i" -lt 100 ]; do
    CAPTURE_RUNNING=$(docker inspect --format '{{.State.Running}}' "$CAPTURE_ID")
    [ "$CAPTURE_RUNNING" = false ] && break
    [ "$CAPTURE_RUNNING" = true ] || {
        echo "Nao foi possivel consultar o estado do container de captura." >&2
        exit 1
    }
    sleep 0.1
    i=$((i + 1))
done
if [ "$CAPTURE_RUNNING" != false ]; then
    echo "Tempo esgotado aguardando o tcpdump." >&2
    exit 1
fi
CAPTURE_EXIT=$(docker wait "$CAPTURE_ID")
CAPTURE_LOG=$(docker logs "$CAPTURE_ID" 2>&1)
printf '%s\n' "$CAPTURE_LOG"
if [ "$CAPTURE_EXIT" -ne 0 ]; then
    echo "tcpdump terminou com erro (codigo $CAPTURE_EXIT)." >&2
    exit 1
fi
printf '%s' "$CAPTURE_LOG" | grep -Fq '2 packets captured' || {
    echo "tcpdump nao capturou os dois pacotes HTTP esperados." >&2
    exit 1
}
docker rm "$CAPTURE_ID" >/dev/null
CAPTURE_STARTED=0
trap - EXIT HUP INT TERM

echo
echo "Pacotes capturados em $CAPTURE_FILE:"
CAPTURE_OUTPUT=$(compose exec -T monitor_sniffer \
    tcpdump -nn -A -r "/$CAPTURE_FILE" 2>/dev/null)
printf '%s\n' "$CAPTURE_OUTPUT"

printf '%s' "$CAPTURE_OUTPUT" | grep -Fq 'usuario=aluna.demo&senha=SenhaFicticia-2026' || {
    echo "O corpo HTTP nao apareceu na captura. Verifique IFACE (atual: $IFACE)." >&2
    exit 1
}
