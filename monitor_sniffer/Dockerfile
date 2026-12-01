FROM python:3.12-slim

# tcpdump captura; scapy (com cryptography, usada pela camada TLS) disseca os pcaps.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir scapy==2.6.1 cryptography==44.0.0

# Container ocioso: as capturas e análises são iniciadas por "python3 -m lab".
CMD ["sleep", "infinity"]
