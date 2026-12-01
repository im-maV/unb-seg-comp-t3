#!/usr/bin/env python3
"""Inspeciona a conexão TLS com o portal e testa a validação do certificado (Módulo 2).

Casos:
  1. CA do laboratório + nome correto        -> deve conectar (mostra versão, cifra e certificado)
  2. sem a CA do laboratório (CAs do sistema) -> deve falhar: emissor desconhecido
  3. CA correta, mas nome diferente no SNI    -> deve falhar: nome não confere com o certificado

Imprime um JSON em stdout e sai com código 1 se algum caso não se comportar como esperado.
Uso: python /tests/tls_info.py --host rh.empresa.local --cacert /certs/ca.crt
"""
import argparse
import hashlib
import json
import socket
import ssl
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

NOME_ERRADO = "intranet.outra-empresa.local"


def descrever_certificado(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    chave = cert.public_key()
    if isinstance(chave, rsa.RSAPublicKey):
        tipo_chave = f"RSA {chave.key_size} bits"
    elif isinstance(chave, ec.EllipticCurvePublicKey):
        tipo_chave = f"ECDSA {chave.curve.name}"
    else:
        tipo_chave = type(chave).__name__
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        nomes = [f"DNS:{n}" for n in san.get_values_for_type(x509.DNSName)]
        nomes += [f"IP:{ip}" for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        nomes = []
    return {
        "sujeito": cert.subject.rfc4514_string(),
        "emissor": cert.issuer.rfc4514_string(),
        "numero_serie": format(cert.serial_number, "x"),
        "valido_de": cert.not_valid_before_utc.isoformat(),
        "valido_ate": cert.not_valid_after_utc.isoformat(),
        "nomes_alternativos": nomes,
        "chave_publica": tipo_chave,
        "algoritmo_assinatura": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def conectar(endereco: str, porta: int, sni: str, cafile: str | None) -> dict:
    contexto = ssl.create_default_context(cafile=cafile)
    contexto.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((endereco, porta), timeout=5) as sock:
        with contexto.wrap_socket(sock, server_hostname=sni) as tls:
            nome_cifra, _, bits = tls.cipher()
            return {
                "versao": tls.version(),
                "cifra": nome_cifra,
                "bits": bits,
                "alpn": tls.selected_alpn_protocol(),
                "certificado": descrever_certificado(tls.getpeercert(binary_form=True)),
            }


def caso(nome: str, deve_conectar: bool, endereco: str, porta: int, sni: str, cafile: str | None) -> dict:
    resultado = {"caso": nome, "sni": sni, "ca": cafile or "repositório padrão do sistema",
                 "esperado": "conectar" if deve_conectar else "recusar"}
    try:
        resultado["conexao"] = conectar(endereco, porta, sni, cafile)
        resultado["obtido"] = "conectou"
    except ssl.SSLCertVerificationError as e:
        resultado["obtido"] = "recusou"
        resultado["erro"] = e.verify_message or str(e)
    except (ssl.SSLError, OSError) as e:
        resultado["obtido"] = "erro"
        resultado["erro"] = f"{type(e).__name__}: {e}"
    resultado["ok"] = resultado["obtido"] == ("conectou" if deve_conectar else "recusou")
    return resultado


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="rh.empresa.local")
    parser.add_argument("--porta", type=int, default=443)
    parser.add_argument("--cacert", default="/certs/ca.crt")
    args = parser.parse_args()

    endereco = socket.gethostbyname(args.host)
    casos = [
        caso("CA do laboratório e nome correto", True, endereco, args.porta, args.host, args.cacert),
        caso("Sem a CA do laboratório", False, endereco, args.porta, args.host, None),
        caso("Nome do servidor diferente do certificado", False, endereco, args.porta, NOME_ERRADO, args.cacert),
    ]
    with open(args.cacert, "rb") as f:
        ca = descrever_certificado(ssl.PEM_cert_to_DER_cert(f.read().decode()))

    resultado = {"host": args.host, "endereco": endereco, "porta": args.porta,
                 "ca_laboratorio": ca, "casos": casos, "sucesso": all(c["ok"] for c in casos)}
    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    return 0 if resultado["sucesso"] else 1


if __name__ == "__main__":
    sys.exit(main())
