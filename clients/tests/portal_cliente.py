#!/usr/bin/env python3
"""Cliente do Portal RH usado nos experimentos (roda dentro de cliente_func / cliente_rh).

Faz o mesmo que a SPA faz no navegador, usando a mesma API:
  cliente_func: login -> /api/me -> consulta o próprio holerite -> tenta editar (deve receber 403) -> logout
  cliente_rh:   login -> /api/me -> consulta o próprio holerite -> consulta a folha -> edita um holerite
                -> confere a edição -> logout
Os dois terminam reutilizando o cookie depois do logout (o servidor deve recusar com 401).

Imprime em stdout um JSON com cada passo (status recebido x esperado) e o token de sessão,
que o orquestrador usa para procurar o cookie na captura. Sai com código 1 se algum passo falhar.

Exemplos:
  python /tests/portal_cliente.py --perfil cliente_func --base http://rh.empresa.local
  python /tests/portal_cliente.py --perfil cliente_rh --base https://rh.empresa.local --cacert /certs/ca.crt
  python /tests/portal_cliente.py --saude --base http://rh.empresa.local
"""
import argparse
import json
import sys
import time
from pathlib import Path

import requests

DADOS = json.loads(Path(__file__).with_name("dados_demo.json").read_text(encoding="utf-8"))
TIMEOUT = 5


class Execucao:
    def __init__(self, base: str, verificar):
        self.base = base.rstrip("/")
        self.sessao = requests.Session()
        self.sessao.verify = verificar
        self.passos: list[dict] = []

    def chamar(self, acao: str, metodo: str, caminho: str, esperado: int, **kwargs):
        registro = {"acao": acao, "metodo": metodo, "caminho": caminho, "esperado": esperado}
        try:
            r = self.sessao.request(metodo, self.base + caminho, timeout=TIMEOUT, **kwargs)
        except requests.RequestException as erro:
            registro.update(status=None, ok=False, resposta=f"{type(erro).__name__}: {erro}")
            self.passos.append(registro)
            raise
        try:
            corpo = r.json()
        except ValueError:
            corpo = r.text.strip()[:300]
        registro.update(status=r.status_code, ok=r.status_code == esperado, resposta=corpo)
        self.passos.append(registro)
        return corpo


def fluxo(perfil: str, base: str, verificar) -> dict:
    conta = DADOS["clientes"][perfil]
    edicao = DADOS["edicao"]
    ex = Execucao(base, verificar)
    token = None
    erro = None
    try:
        ex.chamar("login", "POST", "/api/login", 200,
                  json={"usuario": conta["usuario"], "senha": conta["senha"]})
        token = ex.sessao.cookies.get("session_id")
        ex.chamar("identificar usuário logado", "GET", "/api/me", 200)
        meus = ex.chamar("consultar o próprio holerite", "GET", "/api/holerite", 200)

        if conta["papel"] == "rh":
            folha = ex.chamar("consultar a folha salarial", "GET", "/api/holerites", 200)
            alvo = next(h for h in folha
                        if h["usuario"] == edicao["usuario"] and h["competencia"] == edicao["competencia"])
            ex.chamar(f"editar holerite de {alvo['usuario']} ({alvo['competencia']})",
                      "POST", f"/api/holerites/{alvo['id']}", 200,
                      json={"salario_bruto": edicao["salario_bruto"], "descontos": edicao["descontos"]})
            ex.chamar("conferir a edição", "GET", f"/api/holerites/{alvo['id']}", 200)
        else:
            alvo = meus[0]
            ex.chamar("tentar editar o próprio holerite (deve ser bloqueado)",
                      "POST", f"/api/holerites/{alvo['id']}", 403,
                      json={"salario_bruto": 99999.0, "descontos": 0.0})

        ex.chamar("logout", "POST", "/api/logout", 200)
        if token:
            ex.chamar("reutilizar o cookie após o logout (deve falhar)", "GET", "/api/me", 401,
                      cookies={"session_id": token})
    except (requests.RequestException, StopIteration, KeyError, IndexError, TypeError) as e:
        erro = f"{type(e).__name__}: {e}"

    return {
        "perfil": perfil,
        "usuario": conta["usuario"],
        "base": base,
        "token_sessao": token,
        "passos": ex.passos,
        "erro": erro,
        "sucesso": erro is None and token is not None and all(p["ok"] for p in ex.passos),
    }


def aguardar(base: str, verificar, tentativas: int = 45) -> dict:
    ultimo = None
    for _ in range(tentativas):
        try:
            r = requests.get(base.rstrip("/") + "/api/health", timeout=2, verify=verificar)
            if r.status_code == 200:
                return {"sucesso": True, "resposta": r.json()}
            ultimo = f"HTTP {r.status_code}"
        except requests.RequestException as e:
            ultimo = f"{type(e).__name__}: {e}"
        time.sleep(1)
    return {"sucesso": False, "erro": ultimo}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True, help="ex.: http://rh.empresa.local")
    parser.add_argument("--perfil", choices=sorted(DADOS["clientes"]))
    parser.add_argument("--cacert", help="CA usada para validar o certificado do servidor (HTTPS)")
    parser.add_argument("--saude", action="store_true", help="só espera o portal responder em /api/health")
    args = parser.parse_args()

    verificar = args.cacert or True
    if args.saude:
        resultado = aguardar(args.base, verificar)
    elif args.perfil:
        resultado = fluxo(args.perfil, args.base, verificar)
    else:
        parser.error("informe --perfil ou --saude")

    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    return 0 if resultado["sucesso"] else 1


if __name__ == "__main__":
    sys.exit(main())
