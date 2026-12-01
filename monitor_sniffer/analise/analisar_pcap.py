#!/usr/bin/env python3
"""Dissecador das capturas do laboratório (roda no container monitor_sniffer).

Lê um .pcap do tcpdump, remonta cada conexão TCP e descreve o que um observador
da rede consegue extrair dela:
  * HTTP: pares requisição/resposta completos (linha inicial, cabeçalhos e corpo);
  * TLS:  metadados do handshake em claro (SNI, ALPN, versão, cifra) e os registros
          cifrados (quantidade, bytes, entropia).
Também procura valores sensíveis (--segredo) nos bytes capturados.

Saída: JSON em stdout.
Uso:   python /analise/analisar_pcap.py /captures/modulo1_http.pcap --segredo AcessoPortal2026
"""
import argparse
import json
import math
import re
import sys
import zlib
from collections import Counter

from scapy.all import IP, TCP, Padding, load_layer, rdpcap

load_layer("tls")
from scapy.layers.tls.crypto.suites import _tls_cipher_suites  # noqa: E402
from scapy.layers.tls.record import TLS  # noqa: E402

VERSOES_TLS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TIPOS_REGISTRO = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data"}
LINHA_REQUISICAO = re.compile(r"^[A-Z]+ \S+ HTTP/1\.[01]$")
LIMITE_CORPO = 6000


def entropia(dados: bytes) -> float:
    """Entropia de Shannon em bits por byte (0 a 8). Texto fica perto de 5; dados cifrados, perto de 8."""
    if not dados:
        return 0.0
    n = len(dados)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(dados).values()), 3)


def versao_tls(valor: int) -> str:
    return VERSOES_TLS.get(valor, hex(valor))


# Remontagem TCP

def carga_tcp(ip, tcp) -> bytes:
    bruto = bytes(tcp.payload)
    if Padding in tcp:  # preenchimento Ethernet de quadros pequenos
        bruto = bruto[: len(bruto) - len(tcp[Padding])]
    tamanho = ip.len - ip.ihl * 4 - tcp.dataofs * 4
    return bruto[:tamanho] if 0 <= tamanho <= len(bruto) else bruto


def juntar_segmentos(segmentos: dict[int, bytes]) -> bytes:
    """Ordena por número de sequência e descarta retransmissões e sobreposições."""
    fluxo = bytearray()
    proximo = None
    for seq in sorted(segmentos):
        dados = segmentos[seq]
        if proximo is not None and seq < proximo:
            dados = dados[proximo - seq:]
        fluxo += dados
        fim = seq + len(segmentos[seq])
        proximo = fim if proximo is None else max(proximo, fim)
    return bytes(fluxo)


def remontar(pacotes) -> list[dict]:
    conexoes: dict[frozenset, dict] = {}
    for p in pacotes:
        if IP not in p or TCP not in p:
            continue
        ip, tcp = p[IP], p[TCP]
        origem, destino = (ip.src, tcp.sport), (ip.dst, tcp.dport)
        c = conexoes.setdefault(frozenset((origem, destino)),
                                {"cliente": None, "pontas": (origem, destino), "pacotes": 0, "segmentos": {}})
        c["pacotes"] += 1
        flags = int(tcp.flags)
        if flags & 0x02 and not flags & 0x10:  # SYN sem ACK: quem abriu a conexão
            c["cliente"] = origem
        dados = carga_tcp(ip, tcp)
        if dados:
            c["segmentos"].setdefault(origem, {}).setdefault(tcp.seq, dados)

    resultado = []
    for c in conexoes.values():
        a, b = c["pontas"]
        cliente = c["cliente"] or (a if a[1] > b[1] else b)  # sem SYN: porta efêmera é a do cliente
        servidor = b if cliente == a else a
        resultado.append({
            "cliente": cliente,
            "servidor": servidor,
            "pacotes": c["pacotes"],
            "ida": juntar_segmentos(c["segmentos"].get(cliente, {})),
            "volta": juntar_segmentos(c["segmentos"].get(servidor, {})),
        })
    resultado.sort(key=lambda f: (f["cliente"][0], f["cliente"][1]))
    return resultado


# HTTP

def ler_chunked(fluxo: bytes, i: int) -> tuple[bytes, int]:
    corpo = bytearray()
    while True:
        fim_linha = fluxo.find(b"\r\n", i)
        if fim_linha < 0:
            return bytes(corpo), len(fluxo)
        tamanho = int(fluxo[i:fim_linha].split(b";")[0] or b"0", 16)
        i = fim_linha + 2
        if tamanho == 0:
            fim = fluxo.find(b"\r\n\r\n", i - 2)
            return bytes(corpo), (fim + 4 if fim >= 0 else len(fluxo))
        corpo += fluxo[i:i + tamanho]
        i += tamanho + 2


def mensagens_http(fluxo: bytes) -> list[dict]:
    mensagens = []
    i = 0
    while i < len(fluxo):
        fim_cabecalho = fluxo.find(b"\r\n\r\n", i)
        if fim_cabecalho < 0:
            break
        linhas = fluxo[i:fim_cabecalho].decode("latin-1").split("\r\n")
        inicio = linhas[0]
        if not (inicio.startswith("HTTP/1.") or LINHA_REQUISICAO.match(inicio)):
            break
        cabecalhos = [[k.strip(), v.strip()] for k, v in (l.split(":", 1) for l in linhas[1:] if ":" in l)]
        indice = {k.lower(): v for k, v in cabecalhos}
        i = fim_cabecalho + 4

        if "chunked" in indice.get("transfer-encoding", "").lower():
            corpo, i = ler_chunked(fluxo, i)
        elif "content-length" in indice:
            n = int(indice["content-length"])
            corpo, i = fluxo[i:i + n], i + n
        else:
            corpo = b""

        if indice.get("content-encoding", "").lower() in {"gzip", "deflate"} and corpo:
            try:
                corpo = zlib.decompress(corpo, 47)  # aceita gzip e zlib
            except zlib.error:
                pass

        texto = corpo.decode("utf-8", "replace")
        mensagens.append({
            "inicio": inicio,
            "cabecalhos": cabecalhos,
            "corpo": texto[:LIMITE_CORPO] + ("…" if len(texto) > LIMITE_CORPO else ""),
        })
    return mensagens


def analisar_http(ida: bytes, volta: bytes) -> dict:
    requisicoes = mensagens_http(ida)
    respostas = mensagens_http(volta)
    trocas = [{"requisicao": req, "resposta": respostas[n] if n < len(respostas) else None}
              for n, req in enumerate(requisicoes)]
    return {"trocas": trocas}


# TLS

def registros_tls(fluxo: bytes) -> list[tuple[int, bytes]]:
    registros = []
    i = 0
    while i + 5 <= len(fluxo):
        tipo, maior = fluxo[i], fluxo[i + 1]
        tamanho = int.from_bytes(fluxo[i + 3:i + 5], "big")
        if tipo not in TIPOS_REGISTRO or maior != 3:
            break
        registros.append((tipo, fluxo[i:i + 5 + tamanho]))
        i += 5 + tamanho
    return registros


def mensagens_handshake(registro: bytes) -> list:
    try:
        return list(getattr(TLS(registro), "msg", None) or [])
    except Exception:  # registro cifrado ou incompleto
        return []


def extensoes(mensagem) -> list:
    return list(getattr(mensagem, "ext", None) or [])


def analisar_lado_tls(fluxo: bytes, info: dict) -> dict:
    contagem = Counter()
    dados_aplicacao = bytearray()
    em_claro = []
    cifrado = False  # depois do ChangeCipherSpec, o handshake também vai cifrado

    for tipo, registro in registros_tls(fluxo):
        contagem[TIPOS_REGISTRO[tipo]] += 1
        if tipo == 23:
            dados_aplicacao += registro[5:]
        elif tipo == 20:
            cifrado = True
        elif tipo == 22 and not cifrado:
            for m in mensagens_handshake(registro):
                nome = type(m).__name__
                em_claro.append(nome)
                if nome == "TLSClientHello":
                    hello = {"cifras_oferecidas": len(m.ciphers or [])}
                    for e in extensoes(m):
                        en = type(e).__name__
                        if en == "TLS_Ext_ServerName":
                            hello["sni"] = [s.servername.decode(errors="replace") for s in e.servernames]
                        elif en == "TLS_Ext_ALPN":
                            hello["alpn"] = [p.protocol.decode(errors="replace") for p in e.protocols]
                        elif en == "TLS_Ext_SupportedVersion_CH":
                            hello["versoes_oferecidas"] = [versao_tls(v) for v in e.versions]
                    info["client_hello"] = hello
                elif nome in {"TLSServerHello", "TLS13ServerHello"}:
                    versao = m.version
                    for e in extensoes(m):
                        if type(e).__name__ == "TLS_Ext_SupportedVersion_SH":
                            versao = e.version
                    info["server_hello"] = {
                        "versao": versao_tls(versao),
                        "cifra": _tls_cipher_suites.get(m.cipher, hex(m.cipher)),
                    }
                elif nome in {"TLSCertificate", "TLS13Certificate"}:
                    info["certificado_em_claro"] = True

    return {
        "registros": dict(contagem),
        "handshake_em_claro": em_claro,
        "bytes_dados_aplicacao": len(dados_aplicacao),
        "entropia_dados_aplicacao": entropia(bytes(dados_aplicacao)),
    }


def analisar_tls(ida: bytes, volta: bytes) -> dict:
    info = {"certificado_em_claro": False}
    info["cliente_servidor"] = analisar_lado_tls(ida, info)
    info["servidor_cliente"] = analisar_lado_tls(volta, info)
    return info


# Principal

def protocolo(ida: bytes) -> str:
    if not ida:
        return "sem_dados"
    if ida[0] == 22 and ida[1:2] == b"\x03":
        return "tls"
    primeira_linha = ida.split(b"\r\n", 1)[0].decode("latin-1")
    return "http" if LINHA_REQUISICAO.match(primeira_linha) else "desconhecido"


def analisar(arquivo: str, segredos: list[str]) -> dict:
    pacotes = rdpcap(arquivo)
    conexoes = remontar(pacotes)
    fluxos = []
    for f in conexoes:
        proto = protocolo(f["ida"])
        item = {
            "cliente": f"{f['cliente'][0]}:{f['cliente'][1]}",
            "servidor": f"{f['servidor'][0]}:{f['servidor'][1]}",
            "pacotes": f["pacotes"],
            "bytes_cliente_servidor": len(f["ida"]),
            "bytes_servidor_cliente": len(f["volta"]),
            "protocolo": proto,
            "entropia_carga": entropia(f["ida"] + f["volta"]),
        }
        if proto == "http":
            item.update(analisar_http(f["ida"], f["volta"]))
        elif proto == "tls":
            item["tls"] = analisar_tls(f["ida"], f["volta"])
        fluxos.append(item)

        # Procura os segredos nos bytes crus de cada sentido.
        item["segredos_encontrados"] = [s for s in segredos
                                        if s.encode() in f["ida"] or s.encode() in f["volta"]]

    todos = b"".join(f["ida"] + f["volta"] for f in conexoes)
    return {
        "arquivo": arquivo,
        "pacotes": len(pacotes),
        "conexoes": len(fluxos),
        "bytes_carga": len(todos),
        "entropia_carga_total": entropia(todos),
        "segredos": [{"valor": s, "encontrado": any(s in f["segredos_encontrados"] for f in fluxos)}
                     for s in segredos],
        "fluxos": fluxos,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pcap")
    parser.add_argument("--segredo", action="append", default=[], help="valor sensível a procurar (repetível)")
    args = parser.parse_args()
    print(json.dumps(analisar(args.pcap, args.segredo), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
