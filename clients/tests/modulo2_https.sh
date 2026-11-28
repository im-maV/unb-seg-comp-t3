#!/bin/sh
# PLACEHOLDER - Módulo 2: HTTPS e validação de certificado
# curl --cacert /certs/ca.crt https://rh.empresa.local/login
# openssl s_client -connect 172.21.0.10:443 -CAfile /certs/ca.crt -showcerts
# curl https://rh.empresa.local/login   # sem --cacert: deve falhar a validação
