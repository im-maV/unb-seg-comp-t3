#!/usr/bin/env python3
"""Gera a CA do laboratório e o certificado do servidor rh.empresa.local.

Executado dentro da imagem do cliente (que tem a biblioteca cryptography):
  python3 -m lab certs            (no host, a partir da raiz do repositório)

Arquivos gerados no diretório de saída: ca.crt, ca.key, server.crt, server.key.
"""
import argparse
import datetime as dt
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ARQUIVOS = ("ca.crt", "ca.key", "server.crt", "server.key")
HOST = "rh.empresa.local"
IP_SERVIDOR = "172.21.0.10"


def nome(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Empresa Ficticia - Laboratorio CIC0201"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def gerar_ca(agora: dt.datetime):
    chave = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    sujeito = nome("RH-Lab-CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujeito)
        .issuer_name(sujeito)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - dt.timedelta(minutes=5))
        .not_valid_after(agora + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(chave.public_key()), critical=False)
        .sign(chave, hashes.SHA256())
    )
    return chave, cert


def gerar_servidor(agora: dt.datetime, ca_chave, ca_cert):
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(nome(HOST))
        .issuer_name(ca_cert.subject)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - dt.timedelta(minutes=5))
        .not_valid_after(agora + dt.timedelta(days=180))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName(HOST),
            x509.IPAddress(ipaddress.ip_address(IP_SERVIDOR)),
        ]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(chave.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_chave.public_key()), critical=False)
        .sign(ca_chave, hashes.SHA256())
    )
    return chave, cert


def gravar(destino: Path, chave, cert, prefixo: str) -> None:
    (destino / f"{prefixo}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    arquivo_chave = destino / f"{prefixo}.key"
    arquivo_chave.write_bytes(chave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    arquivo_chave.chmod(0o600)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("destino", type=Path)
    parser.add_argument("--forcar", action="store_true", help="sobrescreve certificados existentes")
    args = parser.parse_args()

    if all((args.destino / a).exists() for a in ARQUIVOS) and not args.forcar:
        print("certificados já existem; use --forcar para gerar de novo")
        return 0

    agora = dt.datetime.now(dt.timezone.utc)
    ca_chave, ca_cert = gerar_ca(agora)
    srv_chave, srv_cert = gerar_servidor(agora, ca_chave, ca_cert)
    gravar(args.destino, ca_chave, ca_cert, "ca")
    gravar(args.destino, srv_chave, srv_cert, "server")
    print(f"CA e certificado de {HOST} (SAN: DNS:{HOST}, IP:{IP_SERVIDOR}) gerados em {args.destino}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
