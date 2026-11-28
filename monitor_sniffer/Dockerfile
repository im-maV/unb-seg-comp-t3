FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump iproute2 \
 && rm -rf /var/lib/apt/lists/*

# Container ocioso: as capturas são iniciadas por scripts/capture.sh
CMD ["sleep", "infinity"]
