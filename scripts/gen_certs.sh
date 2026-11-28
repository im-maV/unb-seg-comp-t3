#!/bin/bash
# Gera CA de laboratório + certificado do servidor em ./certs (requer openssl no host; no Windows use WSL).
set -e
cd "$(dirname "$0")/../certs"

openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -days 365 -subj "/CN=RH-Lab-CA" -out ca.crt

openssl req -newkey rsa:2048 -nodes -keyout server.key -subj "/CN=rh.empresa.local" -out server.csr
printf "subjectAltName=DNS:rh.empresa.local,IP:172.21.0.10\n" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 180 -extfile server.ext -out server.crt
rm -f server.csr server.ext
echo "Certificados gerados em $(pwd)"
