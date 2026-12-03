FROM debian:bookworm-slim

# iptables: firewall | ulogd2: grava os bloqueios enviados ao NFLOG | tzdata: horário local nos registros
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables nftables ulogd2 tzdata iproute2 iputils-ping procps \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
