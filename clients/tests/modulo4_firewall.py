#!/usr/bin/env python3
"""Testes de conexão do Módulo 4 (firewall), executados nas estações cliente_func e cliente_rh.

Lê a matriz de testes (modulo4_testes.json) e tenta cada conexão da estação indicada em --perfil.
Do ponto de vista da estação, cada tentativa termina de um destes jeitos:
  conectou      o destino aceitou a conexão TCP (SYN-ACK)
  respondeu     o destino respondeu ao ping
  recusada      o destino respondeu com RST: o host é alcançável, só não há serviço na porta
  rejeitada     chegou um ICMP "destino inalcançável" (o firewall usa REJECT com admin-prohibited)
  sem resposta  nada voltou dentro do prazo: o pacote foi descartado no caminho (DROP)

Também serve de estação "ouvinte" (--escutar) para o teste em que um servidor tenta abrir
uma conexão com a estação: atende uma conexão (ou desiste após --segundos) e encerra.

Exemplos:
  python /tests/modulo4_firewall.py --perfil cliente_func --cacert /certs/ca.crt
  python /tests/modulo4_firewall.py --perfil cliente_rh --cacert /certs/ca.crt --json
  python /tests/modulo4_firewall.py --escutar 4444 --segundos 20
"""
import argparse
import errno
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests

PASTA = Path(__file__).resolve().parent
MATRIZ = json.loads((PASTA / "modulo4_testes.json").read_text(encoding="utf-8"))
PRAZO = MATRIZ["prazo_segundos"]
PERMITIDOS = {"conectou", "respondeu"}
ROTULOS = {"conectou": "ACESSÍVEL  ", "respondeu": "ACESSÍVEL  ", "recusada": "SEM SERVIÇO",
           "rejeitada": "BLOQUEADO  ", "sem resposta": "BLOQUEADO  "}


def conectar(destino: str, porta: int) -> tuple[str, str]:
    """Só o handshake TCP, para classificar o que o firewall faz com o SYN."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(PRAZO)
    try:
        s.connect((destino, porta))
        return "conectou", "conexão TCP estabelecida (SYN-ACK recebido)"
    except TimeoutError:
        return "sem resposta", f"nenhuma resposta em {PRAZO} s: pacote descartado (DROP)"
    except ConnectionRefusedError:
        return "recusada", "RST recebido: host alcançável, porta sem serviço"
    except OSError as e:
        if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM):
            return "rejeitada", f"ICMP destino inalcançável ({e.strerror}): recusada pelo firewall (REJECT)"
        return "erro", f"{type(e).__name__}: {e}"
    finally:
        s.close()


def teste_tcp(t: dict, _verificar) -> dict:
    resultado, detalhe = conectar(t["destino"], t["porta"])
    return {"resultado": resultado, "detalhe": detalhe}


def teste_http(t: dict, verificar) -> dict:
    r = teste_tcp(t, verificar)
    if r["resultado"] != "conectou":
        return r
    try:
        resp = requests.get(t["url"], timeout=5, verify=verificar, allow_redirects=False)
    except requests.RequestException as e:
        r["detalhe"] = f"TCP conectou, mas a requisição HTTP falhou: {type(e).__name__}: {e}"
        return r
    r["http_status"] = resp.status_code
    if "location" in resp.headers:
        r["detalhe"] = f"GET {t['url']} -> {resp.status_code}, Location: {resp.headers['location']}"
    else:
        r["detalhe"] = f"GET {t['url']} -> {resp.status_code} {resp.text.strip()[:80]}"
    return r


def teste_ping(t: dict, _verificar) -> dict:
    p = subprocess.run(["ping", "-c", "2", "-W", "1", t["destino"]], capture_output=True, text=True)
    resumo = next((linha for linha in p.stdout.splitlines() if "transmitted" in linha), p.stdout.strip()[-120:])
    if p.returncode == 0:
        return {"resultado": "respondeu", "detalhe": resumo}
    return {"resultado": "sem resposta", "detalhe": f"{resumo}: echo request descartado (DROP)"}


TIPOS = {"tcp": teste_tcp, "http": teste_http, "ping": teste_ping}


def executar(perfil: str, verificar, ids: set[str] | None) -> dict:
    testes = [t for t in MATRIZ["testes"] if t["origem"] == perfil and (not ids or t["id"] in ids)]
    resultados = []
    for t in testes:
        inicio = time.monotonic()
        r = TIPOS[t["tipo"]](t, verificar)
        r.update(id=t["id"], origem=perfil, origem_ip=meu_ip(), tipo=t["tipo"], destino=t["destino"],
                 porta=t.get("porta"), servico=t["servico"], descricao=t["descricao"],
                 esperado=t["esperado"], regra=t["regra"], duracao_s=round(time.monotonic() - inicio, 2))
        r["passou"] = r["resultado"] in PERMITIDOS
        if r["passou"] and "http_esperado" in t:
            r["passou"] = r.get("http_status") == t["http_esperado"]
        resultados.append(r)
    return {"perfil": perfil, "ip": meu_ip(), "testes": resultados}


def meu_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("172.21.0.10", 9))  # UDP não envia nada: só escolhe a interface de saída
        return s.getsockname()[0]
    except OSError:
        return "?"
    finally:
        s.close()


def escutar(porta: int, segundos: int) -> dict:
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    servidor.bind(("0.0.0.0", porta))
    servidor.listen(1)
    servidor.settimeout(segundos)
    try:
        conexao, (ip, _) = servidor.accept()
    except TimeoutError:
        return {"porta": porta, "recebida": False}
    finally:
        servidor.close()
    with conexao:
        conexao.settimeout(2)
        try:
            conexao.recv(1024)
        except OSError:
            pass
        corpo = f"{socket.gethostname()}: conexao recebida de {ip}\n".encode()
        conexao.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                        + str(len(corpo)).encode() + b"\r\n\r\n" + corpo)
    return {"porta": porta, "recebida": True, "de": ip}


def texto(dados: dict) -> str:
    linhas = [f"Estação {dados['perfil']} ({dados['ip']})", ""]
    for r in dados["testes"]:
        alvo = f"{r['destino']}:{r['porta']}" if r["porta"] else r["destino"]
        marca = ROTULOS.get(r["resultado"], "ERRO")
        linhas.append(f"{r['id']}  {marca}  {alvo:<20} {r['servico']:<28} {r['resultado']:<13} ({r['duracao_s']} s)")
        linhas.append(f"      {r['detalhe']}")
    return "\n".join(linhas)


def main() -> int:
    perfis = sorted({t["origem"] for t in MATRIZ["testes"] if t["origem"].startswith("cliente")})
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--perfil", choices=perfis, help="estação onde o script está rodando")
    parser.add_argument("--cacert", help="CA usada para validar o certificado do servidor (HTTPS)")
    parser.add_argument("--teste", action="append", help="roda só este ID (pode repetir)")
    parser.add_argument("--json", action="store_true", help="saída em JSON (usada pelo python3 -m lab)")
    parser.add_argument("--escutar", type=int, metavar="PORTA", help="atende uma conexão nesta porta e encerra")
    parser.add_argument("--segundos", type=int, default=20, help="prazo do --escutar")
    args = parser.parse_args()

    if args.escutar:
        print(json.dumps(escutar(args.escutar, args.segundos), ensure_ascii=False))
        return 0
    if not args.perfil:
        parser.error("informe --perfil ou --escutar")

    dados = executar(args.perfil, args.cacert or True, set(args.teste or []))
    print(json.dumps(dados, ensure_ascii=False, indent=2) if args.json else texto(dados))
    return 0


if __name__ == "__main__":
    sys.exit(main())
