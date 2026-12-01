"""Módulo 1 - Comunicação insegura (HTTP sem criptografia).

Sobe o ambiente em modo inseguro, captura o tráfego enquanto os dois clientes usam o
portal (login, consulta e, no RH, edição da folha) e mostra, a partir do pcap, tudo o
que um observador da rede consegue ler: credenciais, cookie de sessão, salários,
a edição feita pelo RH e cabeçalhos.
"""
from __future__ import annotations

import json

from . import ambiente as amb
from .captura import analisar, capturar
from .saida import FalhaLab, Passos, verificacao

PCAP = "modulo1_http.pcap"
BASE = f"http://{amb.HOST}"
ARQ = {
    "analise": amb.LOGS / "modulo1_analise.json",
    "clientes": amb.LOGS / "modulo1_clientes.json",
    "rotas": amb.LOGS / "modulo1_rotas.txt",
    "resumo": amb.LOGS / "modulo1_resumo.json",
    "relatorio": amb.LOGS / "modulo1_relatorio.md",
}


# Leitura da análise

def trocas_do_ip(analise: dict, ip: str) -> list[dict]:
    return [t for f in analise["fluxos"] if f["cliente"].startswith(ip + ":") for t in f.get("trocas", [])]


def cabecalhos(msg: dict | None, nome: str) -> list[str]:
    return [v for k, v in (msg or {}).get("cabecalhos", []) if k.lower() == nome]


def corpo_json(msg: dict | None):
    try:
        return json.loads(msg["corpo"]) if msg and msg["corpo"] else None
    except (json.JSONDecodeError, TypeError):
        return None


def status(msg: dict | None) -> int | None:
    try:
        return int(msg["inicio"].split()[1])
    except (TypeError, IndexError, ValueError):
        return None


def primeira(trocas: list[dict], metodo: str, prefixo: str) -> dict | None:
    for t in trocas:
        partes = t["requisicao"]["inicio"].split()
        if partes[0] == metodo and partes[1].split("?")[0].startswith(prefixo):
            return t
    return None


def brl(valor: float) -> str:
    return f"R$ {valor:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


# Verificações

def verificar(analise: dict, clientes: dict) -> list[dict]:
    itens: list[dict] = []

    def item(nome: str, achou: bool, detalhe: str = "", categoria: str = "exposicao") -> None:
        itens.append({"item": nome, "ok": bool(achou), "detalhe": detalhe, "categoria": categoria})

    edicao = amb.DADOS["edicao"]
    for perfil, conta in amb.DADOS["clientes"].items():
        trocas = trocas_do_ip(analise, conta["ip"])
        token = clientes[perfil]["token_sessao"] or "?"

        login = primeira(trocas, "POST", "/api/login")
        corpo = corpo_json(login and login["requisicao"]) or {}
        item(f"[{perfil}] usuário e senha legíveis no POST /api/login",
             corpo.get("usuario") == conta["usuario"] and corpo.get("senha") == conta["senha"],
             login["requisicao"]["corpo"] if login else "requisição de login não encontrada na captura")

        emitido = [v for t in trocas for v in cabecalhos(t["resposta"], "set-cookie") if f"session_id={token}" in v]
        item(f"[{perfil}] cookie de sessão legível na resposta (Set-Cookie)", emitido,
             f"Set-Cookie: {emitido[0]}" if emitido else "")

        reenvios = [t["requisicao"]["inicio"] for t in trocas
                    if any(f"session_id={token}" in v for v in cabecalhos(t["requisicao"], "cookie"))]
        item(f"[{perfil}] mesmo cookie reenviado em {len(reenvios)} requisições (sequestro de sessão possível)",
             reenvios, "\n".join(reenvios))

        consulta = primeira(trocas, "GET", "/api/holerite")
        dados = corpo_json(consulta and consulta["resposta"])
        if isinstance(dados, list) and dados and "salario_liquido" in dados[0]:
            h = dados[0]
            detalhe = (f"{h['nome']} {h['competencia']}: bruto {brl(h['salario_bruto'])}, "
                       f"descontos {brl(h['descontos'])}, líquido {brl(h['salario_liquido'])}")
            item(f"[{perfil}] holerite legível na resposta de GET /api/holerite", True, detalhe)
        else:
            item(f"[{perfil}] holerite legível na resposta de GET /api/holerite", False, "resposta não encontrada")

        if conta["papel"] == "rh":
            folha = primeira(trocas, "GET", "/api/holerites")
            lista = corpo_json(folha and folha["resposta"])
            nomes = sorted({h["nome"] for h in lista}) if isinstance(lista, list) else []
            item(f"[{perfil}] folha salarial completa legível em GET /api/holerites",
                 bool(nomes), f"{len(lista or [])} holerites de: {', '.join(nomes)}")

            edit = primeira(trocas, "POST", "/api/holerites/")
            corpo = corpo_json(edit and edit["requisicao"]) or {}
            achou = (corpo.get("salario_bruto") == edicao["salario_bruto"]
                     and corpo.get("descontos") == edicao["descontos"]
                     and status(edit and edit["resposta"]) == 200)
            item(f"[{perfil}] edição da folha legível (novo salário de {edicao['usuario']})", achou,
                 f"{edit['requisicao']['inicio']}  {edit['requisicao']['corpo']}" if edit else "edição não encontrada")
        else:
            bloqueio = primeira(trocas, "POST", "/api/holerites/")
            codigo = status(bloqueio and bloqueio["resposta"])
            item(f"[{perfil}] tentativa de edição recusada pelo servidor (403)", codigo == 403,
                 f"{bloqueio['requisicao']['inicio']} -> {bloqueio['resposta']['inicio']}" if bloqueio else "",
                 categoria="controle")

    todas = [t for f in analise["fluxos"] for t in f.get("trocas", [])]
    hosts = {v for t in todas for v in cabecalhos(t["requisicao"], "host")}
    agentes = {v for t in todas for v in cabecalhos(t["requisicao"], "user-agent")}
    servidores = {v for t in todas for v in cabecalhos(t["resposta"], "server")}
    item("cabeçalhos legíveis: Host, User-Agent e Server (versão do Nginx)",
         amb.HOST in hosts and agentes and servidores,
         f"Host: {', '.join(sorted(hosts))}\nUser-Agent: {', '.join(sorted(agentes))}\n"
         f"Server: {', '.join(sorted(servidores))}")
    return itens


# Relatório

def relatorio(resumo: dict, analise: dict) -> str:
    linhas = [
        "# Módulo 1 - HTTP sem criptografia",
        "",
        f"Gerado em {resumo['gerado_em']}. Resultado: **{resumo['resultado']}**.",
        "",
        f"- Captura: `{resumo['pcap']['arquivo']}` ({resumo['pcap']['pacotes']} pacotes, "
        f"interface `{resumo['pcap']['interface']}`, filtro `{resumo['pcap']['filtro']}`)",
        f"- SHA-256: `{resumo['pcap']['sha256']}`",
        f"- Entropia média da carga: {analise['entropia_carga_total']} bits/byte (texto legível fica perto de 5)",
        f"- Redes internas isoladas: {'sim' if resumo['redes_isoladas'] else 'não (Docker Desktop)'}",
        "",
        "## O que um observador da rede consegue ler",
        "",
    ]
    for v in resumo["verificacoes"]:
        linhas.append(f"- {'✔' if v['ok'] else '✘'} {v['item']}")
        for d in str(v.get("detalhe") or "").splitlines():
            linhas.append(f"    - `{d[:200]}`")
    linhas += ["", "## Conexões capturadas", "",
               "| Cliente | Servidor | Pacotes | Requisições |", "|---|---|---:|---|"]
    for f in analise["fluxos"]:
        reqs = "<br>".join(t["requisicao"]["inicio"] for t in f.get("trocas", []))
        linhas.append(f"| {f['cliente']} | {f['servidor']} | {f['pacotes']} | {reqs} |")
    linhas += ["", "Abra o pcap no Wireshark e use o filtro `http` ou *Follow > HTTP Stream*.", ""]
    return "\n".join(linhas)


def executar() -> dict:
    passo = Passos(7)

    passo("Preparando o ambiente")
    isoladas = amb.preparar()

    passo("Subindo os containers em modo inseguro (HTTP, firewall aberto)")
    amb.subir("inseguro", "aberto", "http")
    amb.aguardar_portal(BASE)
    amb.resetar_banco()

    passo("Capturando o tráfego enquanto os clientes usam o portal")
    interface = amb.interface_clientes()
    clientes = {}
    with capturar(PCAP, "tcp port 80", interface) as cap:
        for perfil in amb.DADOS["clientes"]:
            clientes[perfil] = amb.executar_cliente(perfil, BASE)
    amb.salvar_json(ARQ["clientes"], clientes)

    passo("Dissecando a captura (scapy no monitor_sniffer)")
    segredos = [c["senha"] for c in amb.DADOS["clientes"].values()]
    analise = analisar(PCAP, segredos)
    amb.salvar_json(ARQ["analise"], analise)

    passo("Procurando as informações expostas no tráfego")
    verificacoes = verificar(analise, clientes)
    for v in verificacoes:
        verificacao(v)

    passo("Registrando as evidências")
    amb.registrar_rotas(ARQ["rotas"], ["cliente_func", "cliente_rh", "gateway", "web", "app"])
    pcap = amb.CAPTURAS / PCAP
    resumo = {
        "modulo": 1,
        "titulo": "HTTP sem criptografia",
        "gerado_em": amb.agora(),
        "resultado": "sucesso" if all(v["ok"] for v in verificacoes) else "falha",
        "redes_isoladas": isoladas,
        "pcap": {**cap, "arquivo": amb.relativo(pcap), "sha256": amb.sha256(pcap)},
        "entropia_carga": analise["entropia_carga_total"],
        "verificacoes": verificacoes,
        "arquivos": [amb.relativo(p) for p in ARQ.values()],
    }
    amb.salvar_json(ARQ["resumo"], resumo)
    amb.salvar_texto(ARQ["relatorio"], relatorio(resumo, analise))

    passo("Resultado")
    if resumo["resultado"] != "sucesso":
        raise FalhaLab(f"Alguma exposição esperada não apareceu na captura. Veja {amb.relativo(ARQ['relatorio'])}.")
    print("\nMódulo 1 concluído com sucesso.")
    print(f"  Abra no Wireshark:  {resumo['pcap']['arquivo']}")
    print(f"  Relatório:          {amb.relativo(ARQ['relatorio'])}")
    return resumo
