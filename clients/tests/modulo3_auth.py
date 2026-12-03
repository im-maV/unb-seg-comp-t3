#!/usr/bin/env python3
"""Testes de autenticacao e integridade do Modulo 3 (executados no cliente).

Fases (--fase):
  acessos  matriz de acesso: autenticacao, papeis, IDOR e cookies invalidos
  antes    o RH le um holerite integro (informa id e HMAC); sucesso = integro
  depois   o RH le o mesmo holerite apos alteracao direta no banco;
           sucesso = o portal ACUSOU a alteracao (integridade_ok = false)
  edicao   tenta editar um holerite com --perfil; sucesso = 403 (com --origem-esperada
           confere se quem negou foi o Nginx, por IP, ou o app, por papel)

Saida: uma linha de JSON (padrao) ou uma tabela PASS/FAIL (--formato tabela).
Codigo de saida: 0 se todos os testes da fase passaram, 1 caso contrario.
Os dados de login ficam em dados_demo.json, ao lado deste arquivo.
"""

import argparse
import json
import sys
from pathlib import Path

import requests

DADOS = json.loads(
    Path(__file__).with_name("dados_demo.json").read_text(encoding="utf-8")
)
TIMEOUT = 5
# Corpo do POST de edicao. Nos testes de 403 ele nao deveria chegar a ser gravado;
# se for (falha de seguranca), o modulo3.sh deve restaurar o banco ao final.
EDICAO_PAYLOAD = DADOS.get("edicao_payload", {"salario_bruto": 1.0, "descontos": 0.0})


def _json(resposta):
    """Corpo JSON da resposta, ou None se faltou resposta, nao foi 200 ou nao e JSON."""
    if resposta is None or resposta.status_code != 200:
        return None
    try:
        return resposta.json()
    except ValueError:
        return None


def _id(resposta):
    dados = _json(resposta)
    if isinstance(dados, list):
        dados = dados[0] if dados else {}
    return dados.get("id") if isinstance(dados, dict) else None


class Teste:
    """Uma sessao HTTP independente. Cada cenario usa a sua, para que o cookie de um
    teste nunca vaze para o seguinte. Os resultados vao para uma lista compartilhada."""

    def __init__(self, base: str, verificar, resultados: list):
        self.base = base.rstrip("/")
        self.sessao = requests.Session()
        self.sessao.verify = verificar
        self.resultados = resultados

    def chamar(self, caso, metodo, caminho, esperado, **kwargs):
        esperados = esperado if isinstance(esperado, tuple) else (esperado,)
        registro = {
            "caso": caso,
            "metodo": metodo,
            "caminho": caminho,
            "esperado": esperado if isinstance(esperado, int) else list(esperado),
        }
        try:
            resposta = self.sessao.request(
                metodo, self.base + caminho, timeout=TIMEOUT, **kwargs
            )
        except (
            requests.RequestException
        ) as erro:  # rede fora do ar nao pode virar traceback
            registro.update(status=None, ok=False, erro=str(erro))
            self.resultados.append(registro)
            return None
        registro.update(
            status=resposta.status_code, ok=resposta.status_code in esperados
        )
        self.resultados.append(registro)
        return resposta

    def login(self, perfil, senha=None, esperado=200, caso=None):
        conta = DADOS["clientes"][perfil]
        return self.chamar(
            caso or f"login de {perfil}",
            "POST",
            "/api/login",
            esperado,
            json={
                "usuario": conta["usuario"],
                "senha": senha if senha is not None else conta["senha"],
            },
        )

    def logado(self, perfil) -> bool:
        resposta = self.login(perfil)
        return resposta is not None and resposta.status_code == 200

    def falha(self, caso, motivo):
        self.resultados.append(
            {
                "caso": caso,
                "metodo": "-",
                "caminho": "-",
                "status": None,
                "esperado": "-",
                "ok": False,
                "erro": motivo,
            }
        )


# --- Fase acessos -------------------------------------------------------------


def _caso_logout(novo):
    t = novo()
    if not t.logado("cliente_func"):
        return
    t.chamar("sessao valida antes do logout", "GET", "/api/me", 200)
    # Guarda o cookie ANTES do logout. O requests tambem descarta o cookie quando o
    # servidor o expira; sem esta copia o teste passaria sem provar que o servidor
    # invalidou a sessao.
    copia = requests.cookies.RequestsCookieJar()  # type: ignore
    copia.update(t.sessao.cookies)
    t.chamar("logout", "POST", "/api/logout", (200, 204))
    t.sessao.cookies = copia
    t.chamar("cookie reutilizado apos logout", "GET", "/api/me", 401)


def _caso_idor(novo):
    rh = novo()
    if not rh.logado("cliente_rh"):
        return
    lista = _json(
        rh.chamar(
            "RH lista a folha (base do teste de IDOR)", "GET", "/api/holerites", 200
        )
    )
    ids = [h["id"] for h in lista] if isinstance(lista, list) else []

    func = novo()
    if not func.logado("cliente_func"):
        return
    proprio = _id(
        func.chamar(
            "funcionario identifica o proprio holerite", "GET", "/api/holerite", 200
        )
    )
    outros = [i for i in ids if i != proprio]
    if proprio is None or not outros:
        func.falha(
            "teste de IDOR", "nao foi possivel escolher dois holerites distintos"
        )
        return
    func.chamar(
        "funcionario le o proprio holerite por id",
        "GET",
        f"/api/holerites/{proprio}",
        200,
    )
    # 404 e nao 403: o app nao revela nem que o holerite de outra pessoa existe.
    func.chamar(
        "funcionario le holerite de outro (IDOR)",
        "GET",
        f"/api/holerites/{outros[0]}",
        404,
    )


def testar_acessos(base, verificar) -> dict:
    resultados: list = []

    def novo():
        return Teste(base, verificar, resultados)

    novo().chamar("sem cookie em /api/me", "GET", "/api/me", 401)

    senha_errada = DADOS["clientes"]["cliente_func"]["senha"] + "-incorreta"
    novo().login("cliente_func", senha_errada, 401, "login com senha errada")

    t = novo()
    nome_cookie = None
    if t.logado("cliente_func"):
        nome_cookie = next(iter(t.sessao.cookies.keys()), None)
        t.chamar("funcionario le o proprio holerite", "GET", "/api/holerite", 200)
        t.chamar("funcionario tenta a folha completa", "GET", "/api/holerites", 403)

    t = novo()
    if t.logado("cliente_rh"):
        t.chamar("RH le a folha completa", "GET", "/api/holerites", 200)

    t = novo()
    if nome_cookie:
        t.sessao.cookies.set(nome_cookie, "0" * 32)
        t.chamar("cookie de sessao inventado", "GET", "/api/me", 401)
    else:
        t.falha(
            "cookie de sessao inventado", "nome do cookie de sessao nao identificado"
        )

    _caso_logout(novo)
    _caso_idor(novo)

    return {
        "testes": resultados,
        "sucesso": bool(resultados) and all(x["ok"] for x in resultados),
    }


# --- Fases antes / depois -------------------------------------------------------


def ler_holerite(base, verificar, holerite_id=None) -> dict:
    resultados: list = []
    t = Teste(base, verificar, resultados)
    if not t.logado("cliente_rh"):
        return {"testes": resultados, "sucesso": False}

    if holerite_id is None:
        lista = _json(t.chamar("RH lista a folha", "GET", "/api/holerites", 200))
        holerite = (
            next((h for h in lista if h["integridade_ok"]), None)
            if isinstance(lista, list)
            else None
        )
    else:
        holerite = _json(
            t.chamar(
                f"RH le o holerite {holerite_id}",
                "GET",
                f"/api/holerites/{holerite_id}",
                200,
            )
        )
    if not isinstance(holerite, dict):
        return {"testes": resultados, "sucesso": False}

    integro = bool(holerite["integridade_ok"])
    return {
        "testes": resultados,
        "holerite": {
            k: holerite[k]
            for k in ("id", "salario_bruto", "descontos", "integridade_ok", "hmac")
        },
        # antes: precisa estar integro. depois: o portal precisa ter ACUSADO a alteracao.
        "sucesso": integro if holerite_id is None else not integro,
    }


# --- Fase edicao ---------------------------------------------------------------


def tentar_edicao(base, verificar, perfil, holerite_id, origem_esperada) -> dict:
    resultados: list = []
    t = Teste(base, verificar, resultados)
    if not t.logado(perfil):
        return {"testes": resultados, "sucesso": False}

    resposta = t.chamar(
        f"{perfil} tenta editar o holerite {holerite_id}",
        "POST",
        f"/api/holerites/{holerite_id}",
        403,
        json=EDICAO_PAYLOAD,
    )
    if resposta is not None:
        # Pagina HTML com "nginx" = negado pelo Nginx (IP); JSON = negado pelo app (papel).
        origem = "nginx" if "nginx" in resposta.text.lower() else "app"
        resultados[-1]["origem"] = origem
        if origem_esperada and origem != origem_esperada:
            resultados[-1]["ok"] = False
    return {"testes": resultados, "sucesso": all(x["ok"] for x in resultados)}


# --- Saida ----------------------------------------------------------------------


def imprimir_tabela(resultado: dict) -> None:
    for t in resultado.get("testes", []):
        extra = (f"  origem={t['origem']}" if "origem" in t else "") + (
            f"  erro={t['erro']}" if t.get("erro") else ""
        )
        print(
            f"{'PASS' if t['ok'] else 'FAIL'}  {t['caso']:<46} {t['metodo']:<5} "
            f"{t['caminho']:<24} esperado={t['esperado']} obtido={t['status']}{extra}"
        )
    if "holerite" in resultado:
        print("holerite:", json.dumps(resultado["holerite"], ensure_ascii=False))
    print("RESULTADO:", "SUCESSO" if resultado.get("sucesso") else "FALHA")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--base", required=True, help="URL base do portal")
    parser.add_argument("--cacert", help="CA do servidor para HTTPS")
    parser.add_argument(
        "--fase", choices=["acessos", "antes", "depois", "edicao"], required=True
    )
    parser.add_argument("--holerite-id", type=int)
    parser.add_argument("--perfil", choices=["cliente_func", "cliente_rh"])
    parser.add_argument("--origem-esperada", choices=["nginx", "app"])
    parser.add_argument("--formato", choices=["json", "tabela"], default="json")
    args = parser.parse_args()

    if args.fase in ("depois", "edicao") and args.holerite_id is None:
        parser.error(f"--holerite-id e obrigatorio na fase {args.fase}")
    if args.fase == "edicao" and not args.perfil:
        parser.error("--perfil e obrigatorio na fase edicao")

    verificar = args.cacert or True
    try:
        if args.fase == "acessos":
            resultado = testar_acessos(args.base, verificar)
        elif args.fase == "edicao":
            resultado = tentar_edicao(
                args.base,
                verificar,
                args.perfil,
                args.holerite_id,
                args.origem_esperada,
            )
        else:
            resultado = ler_holerite(
                args.base,
                verificar,
                args.holerite_id if args.fase == "depois" else None,
            )
    except (IndexError, KeyError, TypeError, ValueError) as erro:
        resultado = {
            "testes": [],
            "erro": f"{type(erro).__name__}: {erro}",
            "sucesso": False,
        }

    if args.formato == "tabela":
        imprimir_tabela(resultado)
        if resultado.get("erro"):
            print("ERRO:", resultado["erro"])
    else:
        print(json.dumps(resultado, ensure_ascii=False))
    return 0 if resultado["sucesso"] else 1


if __name__ == "__main__":
    sys.exit(main())
