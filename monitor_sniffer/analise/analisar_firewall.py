#!/usr/bin/env python3
"""Resumo das tentativas de conexão em capturas do Módulo 4 (roda no container monitor_sniffer).

Para cada pcap, agrupa os pacotes que iniciam uma conversa (SYN sem ACK, ICMP echo request)
por (protocolo, origem, destino, porta) e conta as respostas vistas para cada um:
SYN-ACK, RST, echo reply e ICMP "destino inalcançável" (de quem veio e com qual código).

Comparar a captura do lado das estações com a do lado dos servidores mostra onde cada
tentativa parou: um pacote bloqueado aparece só do lado de quem o enviou.

Saída: JSON em stdout.
Uso:   python /analise/analisar_firewall.py /captures/modulo4_depois_clientes.pcap [outro.pcap ...]
"""
import argparse
import json
import sys

from scapy.all import ICMP, IP, TCP, rdpcap
from scapy.layers.inet import IPerror, TCPerror

SYN, RST, ACK = 0x02, 0x04, 0x10


def analisar(caminho: str) -> dict:
    pacotes = rdpcap(caminho)
    tentativas: dict[tuple, dict] = {}

    def registro(chave: tuple) -> dict:
        proto, origem, destino, porta = chave
        return tentativas.setdefault(chave, {
            "protocolo": proto, "origem": origem, "destino": destino, "porta": porta,
            "pacotes": 0, "syn_ack": 0, "rst": 0, "echo_reply": 0, "icmp_inalcancavel": [],
        })

    for p in pacotes:
        if IP not in p:
            continue
        ip = p[IP]
        if TCP in p and not isinstance(p[TCP].underlayer, IPerror):
            tcp, flags = p[TCP], int(p[TCP].flags)
            if flags & SYN and not flags & ACK:
                registro(("tcp", ip.src, ip.dst, tcp.dport))["pacotes"] += 1
            elif flags & SYN and flags & ACK:
                chave = ("tcp", ip.dst, ip.src, tcp.sport)
                if chave in tentativas:
                    tentativas[chave]["syn_ack"] += 1
            elif flags & RST:
                chave = ("tcp", ip.dst, ip.src, tcp.sport)
                if chave in tentativas:
                    tentativas[chave]["rst"] += 1
        elif ICMP in p:
            icmp = p[ICMP]
            if icmp.type == 8:
                registro(("icmp", ip.src, ip.dst, None))["pacotes"] += 1
            elif icmp.type == 0:
                chave = ("icmp", ip.dst, ip.src, None)
                if chave in tentativas:
                    tentativas[chave]["echo_reply"] += 1
            elif icmp.type == 3 and IPerror in icmp:
                interno = icmp[IPerror]
                porta = icmp[TCPerror].dport if TCPerror in icmp else None
                proto = "tcp" if TCPerror in icmp else str(interno.proto)
                chave = (proto, interno.src, interno.dst, porta)
                if chave in tentativas:
                    tentativas[chave]["icmp_inalcancavel"].append({"de": ip.src, "codigo": icmp.code})

    return {"arquivo": caminho, "pacotes": len(pacotes), "tentativas": list(tentativas.values())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pcaps", nargs="+")
    args = parser.parse_args()
    print(json.dumps({"capturas": [analisar(c) for c in args.pcaps]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
