"""Módulo 4 - Firewall, controle de acesso e monitoramento.

Roda a mesma matriz de testes (clients/tests/modulo4_testes.json) em duas fases:
  antes:  firewall aberto (tudo passa e nada é registrado);
  depois: firewall seguro (gateway/firewall_seguro.sh): política padrão DROP e só o que o portal precisa.

Em cada fase captura o tráfego nas duas interfaces do gateway (lado das estações e lado dos
servidores) e faz uma varredura nmap a partir de cada estação. Na fase "depois" também confere
que o portal continua funcionando, coleta os registros de bloqueio (NFLOG -> ulogd2) e os
contadores de cada regra, e monta a tabela de regras a partir do que está aplicado no kernel
(iptables-save -c), para que a tabela do relatório seja exatamente a que está em vigor.
"""
from __future__ import annotations

import json
import re
import shlex
import time
from collections import Counter

from . import ambiente as amb
from .captura import capturar
from .saida import FalhaLab, Passos, aviso, info, ok, verificacao

BASE = f"https://{amb.HOST}"
CA = "/certs/ca.crt"
MATRIZ = json.loads((amb.RAIZ / "clients" / "tests" / "modulo4_testes.json").read_text(encoding="utf-8"))
PRAZO = MATRIZ["prazo_segundos"]
LOG_BLOQUEIOS = "/var/log/firewall/bloqueios.log"

IPS = {perfil: conta["ip"] for perfil, conta in amb.DADOS["clientes"].items()}
IPS.update(web="172.21.0.10", app="172.21.0.11")
NOMES = {
    "172.20.0.0/24": "rede de clientes", "172.21.0.0/24": "rede de servidores",
    "172.20.0.10/32": "cliente_func", "172.20.0.20/32": "cliente_rh",
    "172.21.0.10/32": "web", "172.21.0.11/32": "app",
}
ORDEM_CADEIAS = {"FORWARD": 0, "INPUT": 1, "OUTPUT": 2}
ACESSIVEIS = {"conectou", "respondeu", "recusada"}  # o destino respondeu (mesmo que com RST)
PERMITIDOS = {"conectou", "respondeu"}
BLOQUEADOS = {"sem resposta", "rejeitada"}

POLITICA = [
    ("P1", "Negação por padrão: o que não está liberado é descartado e registrado.", "R11, R15 e políticas DROP"),
    ("P2", "O portal é acessado só por HTTPS (443). A porta 80 fica aberta só para o Nginx redirecionar ao HTTPS.",
     "R04, R05"),
    ("P3", "A porta administrativa 8443 é exclusiva da estação do RH. As outras estações são recusadas (REJECT).",
     "R06, R07"),
    ("P4", "O backend FastAPI (172.21.0.11:8000) só é acessado pelo Nginx, dentro da rede de servidores. "
           "Acesso direto contornaria o TLS e a restrição de IP do Nginx.", "R08"),
    ("P5", "Servidores não iniciam conexões com as estações, o que contém um servidor comprometido.", "R10"),
    ("P6", "Anti-spoofing: cada interface só aceita origens da própria sub-rede.", "R01"),
    ("P7", "O gateway não expõe serviços: aceita só ping das redes internas.", "R12 a R15"),
    ("P8", "Ping das estações ao servidor web é liberado para diagnóstico, com limite de taxa.", "R09"),
    ("P9", "Firewall com estado: respostas de conexões autorizadas passam e pacotes inválidos são descartados.",
     "R02, R03"),
]

ARQ = {
    "regras": amb.LOGS / "modulo4_tabela_regras.md",
    "iptables": amb.LOGS / "modulo4_iptables.txt",
    "bloqueios": amb.LOGS / "modulo4_bloqueios.log",
    "bloqueios_json": amb.LOGS / "modulo4_bloqueios.json",
    "testes": amb.LOGS / "modulo4_testes.json",
    "varredura": amb.LOGS / "modulo4_nmap.txt",
    "clientes": amb.LOGS / "modulo4_clientes.json",
    "rotas": amb.LOGS / "modulo4_rotas.txt",
    "resumo": amb.LOGS / "modulo4_resumo.json",
    "relatorio": amb.LOGS / "modulo4_relatorio.md",
}


def lado(ip: str) -> str:
    return "clientes" if ip.startswith("172.20.") else "servidores"


def alvo(t: dict) -> str:
    return f"{t['destino']}:{t['porta']}" if t.get("porta") else t["destino"]


# Testes de conexão

def teste_do_servidor(t: dict) -> dict:
    """Um servidor (web, sem Python) tenta abrir conexão com uma estação que está escutando."""
    ouvinte = next(p for p, ip in IPS.items() if ip == t["destino"])
    amb.compose("exec", "-d", ouvinte, "python", "/tests/modulo4_firewall.py",
                "--escutar", str(t["porta"]), "--segundos", str(PRAZO + 6))
    time.sleep(1)
    inicio = time.monotonic()
    comando = (f"timeout {PRAZO + 2} wget -q -T {PRAZO} -O - http://{t['destino']}:{t['porta']}/ 2>&1; "
               f"echo \"codigo=$?\"")
    r = amb.executar(t["origem"], "sh", "-c", comando, check=False, timeout=60)
    saida = r.stdout.strip()
    texto = saida.lower()
    if "conexao recebida" in texto:
        resultado, detalhe = "conectou", saida.splitlines()[0]
    elif "refused" in texto:
        resultado, detalhe = "recusada", "RST recebido: host alcançável, porta sem serviço"
    elif "unreachable" in texto or "no route" in texto:
        resultado, detalhe = "rejeitada", "ICMP destino inalcançável: recusada pelo firewall (REJECT)"
    elif "timed out" in texto or "codigo=143" in texto or "codigo=124" in texto:
        resultado, detalhe = "sem resposta", f"nenhuma resposta em {PRAZO} s: pacote descartado (DROP)"
    else:
        resultado, detalhe = "erro", saida[-200:]
    return {
        "id": t["id"], "origem": t["origem"], "origem_ip": IPS[t["origem"]], "tipo": t["tipo"],
        "destino": t["destino"], "porta": t["porta"], "servico": t["servico"], "descricao": t["descricao"],
        "esperado": t["esperado"], "regra": t["regra"], "resultado": resultado, "detalhe": detalhe,
        "duracao_s": round(time.monotonic() - inicio, 2), "passou": resultado in PERMITIDOS,
    }


def rodar_matriz() -> list[dict]:
    resultados = []
    for perfil in amb.DADOS["clientes"]:
        dados, _ = amb.executar_json(perfil, "python", "/tests/modulo4_firewall.py", "--perfil", perfil,
                                     "--cacert", CA, "--json", timeout=300)
        resultados += dados["testes"]
    resultados += [teste_do_servidor(t) for t in MATRIZ["testes"] if t["origem"] not in amb.DADOS["clientes"]]
    resultados.sort(key=lambda r: r["id"])
    for r in resultados:
        status = f" HTTP {r['http_status']}" if r.get("http_status") else ""
        info(f"{r['id']} {r['origem']} -> {alvo(r)} ({r['servico']}): {r['resultado']}{status}")
    return resultados


def varrer(perfil: str) -> dict:
    v = MATRIZ["varredura"]
    r = amb.executar(perfil, "nmap", "-Pn", "-n", "-T4", "--max-retries", "1", "--reason",
                     "-p", v["portas"], *v["alvos"], check=False, timeout=300)
    portas, host = [], None
    for linha in r.stdout.splitlines():
        m = re.match(r"Nmap scan report for (\S+)", linha)
        if m:
            host = m.group(1)
            continue
        m = re.match(r"(\d+)/tcp\s+(\S+)\s+(\S+)\s*(.*)$", linha)
        if m and host:
            portas.append({"alvo": f"{host}:{m.group(1)}", "estado": m.group(2), "servico": m.group(3),
                           "motivo": m.group(4).strip()})
    abertas = sorted(p["alvo"] for p in portas if p["estado"] == "open")
    info(f"nmap de {perfil}: abertas {', '.join(abertas) or 'nenhuma'}")
    return {"perfil": perfil, "saida": r.stdout, "portas": portas, "abertas": abertas}


def linhas_log() -> list[str]:
    r = amb.executar("gateway", "cat", LOG_BLOQUEIOS, check=False)
    return r.stdout.splitlines() if r.returncode == 0 else []


def fase(nome_fase: str, interfaces: dict) -> dict:
    """Roda a matriz com captura nos dois lados do gateway e, depois, a varredura nmap."""
    inicio_log = len(linhas_log())
    with capturar(f"modulo4_{nome_fase}_clientes.pcap", "ip", interfaces["clientes"]) as cap_c, \
            capturar(f"modulo4_{nome_fase}_servidores.pcap", "ip", interfaces["servidores"]) as cap_s:
        testes = rodar_matriz()
    fim_log = len(linhas_log())
    varreduras = {perfil: varrer(perfil) for perfil in amb.DADOS["clientes"]}
    return {"testes": testes, "capturas": {"clientes": cap_c, "servidores": cap_s},
            "varredura": varreduras, "log": [inicio_log, fim_log]}


# Regras aplicadas (iptables-save -c)

def nome(endereco: str) -> str:
    rotulo = NOMES.get(endereco)
    endereco = endereco.removesuffix("/32")
    return f"{endereco} ({rotulo})" if rotulo else endereco


def interpretar(cadeia: str, tokens: list[str], pacotes: int, interfaces: dict) -> dict:
    r = {"cadeia": cadeia, "pacotes": pacotes, "origem": "qualquer", "destino": "qualquer", "entrada": "",
         "protocolo": "", "porta": "", "condicoes": [], "alvo": "", "prefixo": "", "rejeitar_com": "",
         "comentario": ""}
    rede_da_interface = {v: k for k, v in interfaces.items()}
    i, negar = 0, False
    while i < len(tokens):
        opcao = tokens[i]
        if opcao == "!":
            negar = True
            i += 1
            continue
        valor = tokens[i + 1] if i + 1 < len(tokens) else ""
        exceto = "exceto " if negar else ""
        passo = 2
        if opcao == "-s":
            r["origem"] = exceto + nome(valor)
        elif opcao == "-d":
            r["destino"] = exceto + nome(valor)
        elif opcao == "-i":
            r["entrada"] = valor + (f" (lado {rede_da_interface[valor]})" if valor in rede_da_interface else "")
        elif opcao == "-p":
            r["protocolo"] = valor
        elif opcao == "--dport":
            r["porta"] = valor
        elif opcao == "--icmp-type":
            r["porta"] = "echo-request" if valor == "8" else f"tipo {valor}"
        elif opcao == "--ctstate":
            r["condicoes"].append(f"estado {valor}")
        elif opcao == "--tcp-flags":
            r["condicoes"].append("só SYN (início de conexão)")
            passo = 3
        elif opcao == "--limit":
            r["condicoes"].append(f"até {valor.replace('/sec', '/s')}")
        elif opcao == "--comment":
            r["comentario"] = valor
        elif opcao == "-j":
            r["alvo"] = valor
        elif opcao == "--nflog-prefix":
            r["prefixo"] = valor
        elif opcao == "--reject-with":
            r["rejeitar_com"] = valor
        elif opcao in {"-m", "--nflog-group", "--limit-burst"}:
            pass
        else:
            r["condicoes"].append(f"{exceto}{opcao} {valor}".strip())
        negar = False
        i += passo
    return r


def ler_regras(texto: str, interfaces: dict) -> dict:
    politicas, brutas = {}, []
    for linha in texto.splitlines():
        m = re.match(r"^:(\S+) (\S+) \[(\d+):(\d+)\]", linha)
        if m:
            politicas[m.group(1)] = {"politica": m.group(2), "pacotes": int(m.group(3))}
            continue
        m = re.match(r"^\[(\d+):(\d+)\] -A (\S+) (.*)$", linha)
        if m:
            brutas.append(interpretar(m.group(3), shlex.split(m.group(4)), int(m.group(1)), interfaces))

    # Junta NFLOG + DROP/REJECT com o mesmo critério numa linha só da tabela.
    linhas: list[dict] = []
    for r in brutas:
        criterio = (r["cadeia"], r["comentario"], r["origem"], r["destino"], r["entrada"], r["protocolo"],
                    r["porta"], tuple(r["condicoes"]))
        anterior = linhas[-1] if linhas else None
        if anterior and anterior["criterio"] == criterio and anterior["alvos"][-1] == "NFLOG":
            anterior["alvos"].append(r["alvo"])
            anterior["pacotes"] = r["pacotes"]
            anterior["rejeitar_com"] = r["rejeitar_com"]
            continue
        id_regra, _, descricao = r["comentario"].partition(":")
        linhas.append({**r, "criterio": criterio, "alvos": [r["alvo"]], "id": id_regra.strip(),
                       "descricao": descricao.strip()})
    for linha in linhas:
        del linha["criterio"]
        linha["acao"] = acao(linha, politicas)
    # iptables-save lista INPUT antes de FORWARD; a tabela segue a numeração das regras
    # (a ordem dentro de cada cadeia, que é a ordem de avaliação, é mantida).
    linhas.sort(key=lambda x: ORDEM_CADEIAS.get(x["cadeia"], len(ORDEM_CADEIAS)))
    politicas = dict(sorted(politicas.items(), key=lambda x: ORDEM_CADEIAS.get(x[0], len(ORDEM_CADEIAS))))
    return {"politicas": politicas, "regras": linhas}


def acao(linha: dict, politicas: dict) -> str:
    alvos = linha["alvos"]
    if alvos == ["ACCEPT"]:
        return "ACCEPT"
    if alvos == ["NFLOG", "DROP"]:
        return "registra e descarta (DROP)"
    if alvos == ["NFLOG", "REJECT"]:
        return f"registra e recusa (REJECT {linha['rejeitar_com']})"
    if alvos == ["NFLOG"]:
        return f"registra; a política padrão descarta ({politicas.get(linha['cadeia'], {}).get('politica', '?')})"
    return " + ".join(alvos)


def servico(linha: dict) -> str:
    if not linha["protocolo"]:
        return "qualquer"
    return f"{linha['protocolo']}/{linha['porta']}" if linha["porta"] else linha["protocolo"]


def tabela_regras(regras: dict) -> list[str]:
    linhas = ["| ID | Cadeia | Origem | Destino | Serviço | Condição | Ação | Registro (prefixo) | Pacotes | Descrição |",
              "|---|---|---|---|---|---|---|---|---:|---|"]
    for r in regras["regras"]:
        origem = r["origem"] + (f", entrando por {r['entrada']}" if r["entrada"] else "")
        linhas.append(f"| {r['id']} | {r['cadeia']} | {origem} | {r['destino']} | {servico(r)} | "
                      f"{', '.join(r['condicoes']) or '—'} | {r['acao']} | {r['prefixo'] or '—'} | "
                      f"{r['pacotes']} | {r['descricao']} |")
    for cadeia, p in regras["politicas"].items():
        descricao = ("descarta o que nenhuma regra aceitou" if p["politica"] == "DROP"
                     else "o gateway só origina respostas e mensagens ICMP de erro (REJECT)")
        linhas.append(f"| — | {cadeia} | — | — | — | política padrão | {p['politica']} | — | {p['pacotes']} | "
                      f"{descricao} |")
    return linhas


# Registros de bloqueio (ulogd2, formato do alvo LOG)

def ler_bloqueio(linha: str) -> dict | None:
    m = re.match(r"^(\w{3}\s+\d+\s[\d:]{8})\s+(\S+)\s+(FW-[A-Z-]+:)\s+(.*)$", linha)
    if not m:
        return None
    campos = dict(re.findall(r"(\w+)=(\S*)", m.group(4)))
    return {
        "quando": m.group(1), "prefixo": m.group(3), "entrada": campos.get("IN", ""), "saida": campos.get("OUT", ""),
        "origem": campos.get("SRC"), "destino": campos.get("DST"), "protocolo": campos.get("PROTO"),
        "porta_origem": campos.get("SPT"), "porta_destino": campos.get("DPT"), "linha": linha,
    }


def bloqueios_do_teste(r: dict, bloqueios: list[dict]) -> list[dict]:
    def combina(b: dict) -> bool:
        if b["origem"] != r["origem_ip"] or b["destino"] != r["destino"]:
            return False
        if r["tipo"] == "ping":
            return b["protocolo"] == "ICMP"
        return b["protocolo"] == "TCP" and b["porta_destino"] == str(r["porta"])
    return [b for b in bloqueios if combina(b)]


# Capturas

def analisar_capturas(arquivos: list[str]) -> dict[str, dict]:
    dados, codigo = amb.executar_json("monitor_sniffer", "python", "/analise/analisar_firewall.py",
                                      *[f"/captures/{a}" for a in arquivos], timeout=300)
    if codigo != 0:
        raise FalhaLab("A análise das capturas do Módulo 4 falhou.")
    ok(f"{len(arquivos)} capturas dissecadas")
    return {c["arquivo"].rsplit("/", 1)[-1]: c for c in dados["capturas"]}


def rastro(r: dict, nome_fase: str, capturas: dict) -> dict:
    """Onde a tentativa apareceu: lado de quem enviou, lado do destino e respostas vistas."""
    protocolo = "icmp" if r["tipo"] == "ping" else "tcp"
    porta = None if protocolo == "icmp" else r["porta"]
    chave = (protocolo, r["origem_ip"], r["destino"], porta)

    def achar(lado_rede: str) -> dict | None:
        captura = capturas[f"modulo4_{nome_fase}_{lado_rede}.pcap"]
        return next((x for x in captura["tentativas"]
                     if (x["protocolo"], x["origem"], x["destino"], x["porta"]) == chave), None)

    lado_origem, lado_destino = lado(r["origem_ip"]), lado(r["destino"])
    na_origem = achar(lado_origem) or {}
    no_destino = achar(lado_destino) if lado_destino != lado_origem else None
    unidade = "echo request" if protocolo == "icmp" else "SYN"
    respostas = []
    if na_origem.get("syn_ack"):
        respostas.append("SYN-ACK")
    if na_origem.get("rst"):
        respostas.append("RST")
    if na_origem.get("echo_reply"):
        respostas.append("echo reply")
    for icmp in {(i["de"], i["codigo"]) for i in na_origem.get("icmp_inalcancavel", [])}:
        respostas.append(f"ICMP inalcançável código {icmp[1]} de {icmp[0]}")
    partes = [f"{na_origem.get('pacotes', 0)} {unidade} no lado {'das estações' if lado_origem == 'clientes' else 'dos servidores'}"]
    if lado_destino != lado_origem:
        partes.append(f"{(no_destino or {}).get('pacotes', 0)} no lado "
                      f"{'das estações' if lado_destino == 'clientes' else 'dos servidores'}")
    partes.append(", ".join(respostas) if respostas else "sem resposta")
    return {
        "enviados": na_origem.get("pacotes", 0),
        "chegaram": None if no_destino is None and lado_destino == lado_origem else (no_destino or {}).get("pacotes", 0),
        "respostas": respostas,
        "resumo": "; ".join(partes),
    }


# Verificações

def verificar(antes: dict, depois: dict, regras: dict, bloqueios: list[dict], clientes: dict,
              ulogd: bool) -> list[dict]:
    itens: list[dict] = []

    def item(texto: str, achou: bool, detalhe: str = "", categoria: str = "") -> None:
        itens.append({"item": texto, "ok": bool(achou), "detalhe": detalhe, "categoria": categoria})

    pol = regras["politicas"]
    item("política padrão DROP nas cadeias FORWARD e INPUT do gateway",
         pol.get("FORWARD", {}).get("politica") == "DROP" and pol.get("INPUT", {}).get("politica") == "DROP",
         ", ".join(f"{c}: {p['politica']}" for c, p in pol.items()), "politica")
    ids = {r["id"] for r in regras["regras"]}
    citados = {t["regra"] for t in MATRIZ["testes"]}
    item("toda regra citada nos testes está aplicada no gateway", citados <= ids,
         f"faltando: {', '.join(sorted(citados - ids))}" if citados - ids else f"{len(ids)} IDs aplicados",
         "politica")
    item("ulogd2 em execução no gateway (registro de bloqueios)", ulogd, LOG_BLOQUEIOS, "registro")

    for perfil, dados in clientes.items():
        item(f"[{perfil}] fluxo completo do portal por HTTPS funciona com o firewall ativo", dados["sucesso"],
             " | ".join(f"{p['metodo']} {p['caminho']} {p['status']}" for p in dados["passos"]), "funcional")

    prefixos = {r["id"]: r["prefixo"] for r in regras["regras"] if r["prefixo"]}
    por_id_antes = {r["id"]: r for r in antes["testes"]}
    for r in depois["testes"]:
        a = por_id_antes[r["id"]]
        alcancou = a["resultado"] in ACESSIVEIS and (a["rastro"]["chegaram"] is None or a["rastro"]["chegaram"] > 0)
        item(f"{r['id']} antes: {r['descricao']} -> {a['resultado']} (alcançável sem firewall)", alcancou,
             f"{a['detalhe']} | captura: {a['rastro']['resumo']}", "antes")

        if r["esperado"] == "permitido":
            resultado_ok = r["passou"]
            captura_ok = (r["rastro"]["chegaram"] is None or r["rastro"]["chegaram"] > 0) and r["rastro"]["respostas"]
            registro_ok = not r["bloqueios"]
            evidencia = "nenhum registro de bloqueio" if registro_ok else r["bloqueios"][0]["linha"]
        else:
            resultado_ok = r["resultado"] in BLOQUEADOS
            captura_ok = r["rastro"]["chegaram"] in (0, None) and not ({"SYN-ACK", "echo reply"} & set(r["rastro"]["respostas"]))
            esperado = prefixos.get(r["regra"])
            registro_ok = any(b["prefixo"] == esperado for b in r["bloqueios"])
            evidencia = next((b["linha"] for b in r["bloqueios"] if b["prefixo"] == esperado),
                             f"nenhuma linha {esperado} para {r['origem_ip']} -> {alvo(r)}")
        item(f"{r['id']} depois: {r['descricao']} -> {r['resultado']} (esperado: {r['esperado']}, regra {r['regra']})",
             resultado_ok and captura_ok and registro_ok,
             f"{r['detalhe']}\ncaptura: {r['rastro']['resumo']}\nregistro: {evidencia}", "depois")

    contadores = Counter()
    for linha in regras["regras"]:
        contadores[linha["id"]] += linha["pacotes"]
    usadas = sorted({t["regra"] for t in MATRIZ["testes"]})
    item("contador > 0 em toda regra exercitada pelos testes", all(contadores[i] > 0 for i in usadas),
         ", ".join(f"{i}: {contadores[i]}" for i in usadas), "contador")

    esperadas = MATRIZ["varredura"]["abertas_esperadas"]
    for perfil, v in depois["varredura"].items():
        antes_abertas = antes["varredura"][perfil]["abertas"]
        item(f"[{perfil}] nmap com firewall: só os serviços autorizados aparecem abertos",
             v["abertas"] == sorted(esperadas[perfil]),
             f"antes: {', '.join(antes_abertas) or 'nenhuma'}\ndepois: {', '.join(v['abertas']) or 'nenhuma'}",
             "varredura")

    fora_de_teste = [b for b in bloqueios if not b["durante_testes"]]
    item("registros de bloqueio gravados durante a fase com firewall", bool(bloqueios),
         f"{len(bloqueios)} linhas ({len(fora_de_teste)} da varredura nmap ou de outro tráfego)", "registro")
    return itens


# Relatório

def tabela_testes(antes: dict, depois: dict) -> list[str]:
    por_id = {r["id"]: r for r in antes["testes"]}

    def resultado(r: dict) -> str:
        status = f" (HTTP {r['http_status']})" if r.get("http_status") else ""
        return f"{r['resultado']}{status}"

    linhas = ["| Teste | Origem → destino | Serviço | Esperado | Antes (aberto) | Depois (seguro) | Regra | Registro de bloqueio |",
              "|---|---|---|---|---|---|---|---|"]
    for r in depois["testes"]:
        a = por_id[r["id"]]
        registro = r["bloqueios"][0]["prefixo"] if r["bloqueios"] else "—"
        linhas.append(f"| {r['id']} | {r['origem']} → {alvo(r)} | {r['servico']} | {r['esperado']} | "
                      f"{resultado(a)} | {resultado(r)} | {r['regra']} | {registro} |")
    return linhas


def tabela_varredura(antes: dict, depois: dict) -> list[str]:
    perfis = list(depois["varredura"])
    cabecalho = " | ".join(f"{p} antes | {p} depois" for p in perfis)
    linhas = [f"| Alvo | {cabecalho} |", "|---|" + "---|" * (2 * len(perfis))]
    alvos = [p["alvo"] for p in depois["varredura"][perfis[0]]["portas"]]
    for x in alvos:
        celulas = []
        for p in perfis:
            for f in (antes, depois):
                porta = next((q for q in f["varredura"][p]["portas"] if q["alvo"] == x), None)
                celulas.append(f"{porta['estado']} ({porta['motivo']})" if porta else "—")
        linhas.append(f"| {x} | " + " | ".join(celulas) + " |")
    return linhas


def documento_regras(regras: dict, interfaces: dict) -> str:
    linhas = [
        "# Módulo 4 - Tabela de regras do firewall",
        "",
        f"Gerada em {amb.agora()} a partir das regras aplicadas no gateway (`iptables-save -c`), "
        "depois dos testes. A coluna Pacotes mostra quantos pacotes cada regra tratou.",
        "",
        f"Interfaces do gateway: `{interfaces['clientes']}` no lado das estações (172.20.0.0/24) e "
        f"`{interfaces['servidores']}` no lado dos servidores (172.21.0.0/24).",
        "",
        "## Política de segurança",
        "",
        "| Política | Descrição | Regras |",
        "|---|---|---|",
    ]
    linhas += [f"| {p} | {d} | {r} |" for p, d, r in POLITICA]
    linhas += ["", "## Regras aplicadas (dentro de cada cadeia, na ordem em que o kernel as avalia)", ""]
    linhas += tabela_regras(regras)
    linhas += ["", "Fonte: `gateway/firewall_seguro.sh`. Saída bruta em `evidencias/logs/modulo4_iptables.txt`.", ""]
    return "\n".join(linhas)


def relatorio(resumo: dict, antes: dict, depois: dict, regras: dict, bloqueios: list[dict], clientes: dict) -> str:
    linhas = [
        "# Módulo 4 - Firewall, controle de acesso e monitoramento",
        "",
        f"Gerado em {resumo['gerado_em']}. Resultado: **{resumo['resultado']}**.",
        "",
        "- Firewall: `gateway/firewall_seguro.sh` (iptables no gateway, política padrão DROP)",
        f"- Interfaces do gateway: `{resumo['interfaces']['clientes']}` (estações) e "
        f"`{resumo['interfaces']['servidores']}` (servidores)",
        f"- Registro de bloqueios: NFLOG (grupo 1) → ulogd2 → `{LOG_BLOQUEIOS}` no gateway, "
        f"copiado para `{amb.relativo(ARQ['bloqueios'])}`",
        f"- Redes internas isoladas: {'sim' if resumo['redes_isoladas'] else 'não (Docker Desktop)'}",
        "",
        "Capturas feitas nas duas interfaces do gateway durante os testes:",
        "",
        "| Arquivo | Pacotes | SHA-256 |",
        "|---|---:|---|",
    ]
    for c in resumo["capturas"]:
        linhas.append(f"| `{c['arquivo']}` | {c['pacotes']} | `{c['sha256']}` |")
    linhas += ["", "## Política de segurança", "", "| Política | Descrição | Regras |", "|---|---|---|"]
    linhas += [f"| {p} | {d} | {r} |" for p, d, r in POLITICA]
    linhas += ["", "## Tabela de regras (aplicada no gateway)", ""]
    linhas += tabela_regras(regras)
    linhas += [
        "", "## Conexões permitidas e bloqueadas: antes x depois", "",
        "Resultado visto pela estação: *conectou* (SYN-ACK), *respondeu* (ping), *recusada* (RST: o host "
        "respondeu, mas não há serviço), *rejeitada* (ICMP do firewall, REJECT) e *sem resposta* (DROP).", "",
    ]
    linhas += tabela_testes(antes, depois)
    linhas += ["", "### Onde cada tentativa parou (capturas no gateway)", "",
               "| Teste | Antes (aberto) | Depois (seguro) |", "|---|---|---|"]
    por_id = {r["id"]: r for r in antes["testes"]}
    for r in depois["testes"]:
        linhas.append(f"| {r['id']} | {por_id[r['id']]['rastro']['resumo']} | {r['rastro']['resumo']} |")
    linhas += ["", "## Varredura nmap a partir das estações", ""]
    linhas += tabela_varredura(antes, depois)
    linhas += ["", "Saída completa em `evidencias/logs/modulo4_nmap.txt`.", "",
               "## Registros de bloqueio", "",
               "| Prefixo | Linhas registradas |", "|---|---:|"]
    for prefixo, n in Counter(b["prefixo"] for b in bloqueios).most_common():
        linhas.append(f"| {prefixo} | {n} |")
    linhas += ["", "Primeiro registro de cada teste bloqueado:", "", "```"]
    for r in depois["testes"]:
        if r["bloqueios"]:
            linhas.append(f"# {r['id']} {r['descricao']}")
            linhas.append(r["bloqueios"][0]["linha"])
    linhas += ["```", "", "## O portal continua funcionando com o firewall", ""]
    for perfil, dados in clientes.items():
        passos = ", ".join(f"{p['metodo']} {p['caminho']} {p['status']}" for p in dados["passos"])
        linhas.append(f"- {'✔' if dados['sucesso'] else '✘'} {perfil} ({dados['usuario']}): {passos}")
    linhas += ["", "## Verificações", ""]
    for v in resumo["verificacoes"]:
        linhas.append(f"- {'✔' if v['ok'] else '✘'} {v['item']}")
        for d in str(v.get("detalhe") or "").splitlines():
            linhas.append(f"    - `{d[:220]}`")
    linhas += [
        "", "## Como conferir no Wireshark", "",
        "- `modulo4_depois_clientes.pcap` com o filtro `tcp.flags.syn==1 && tcp.flags.ack==0`: as tentativas "
        "bloqueadas aparecem com retransmissões de SYN e sem SYN-ACK.",
        "- O mesmo filtro em `modulo4_depois_servidores.pcap`: só aparecem as conexões permitidas.",
        "- `icmp.type==3 && icmp.code==13`: a recusa da porta 8443 enviada pelo gateway (REJECT).",
        "- Os pcaps `modulo4_antes_*` mostram as mesmas tentativas chegando aos servidores sem firewall.",
        "",
    ]
    return "\n".join(linhas)


# Execução

def executar() -> dict:
    passo = Passos(9)

    passo("Preparando o ambiente e os certificados")
    isoladas = amb.preparar()
    amb.garantir_certificados()

    passo("Antes: subindo o ambiente com o firewall ABERTO")
    amb.subir("seguro", "aberto", "https")
    amb.aguardar_portal(BASE, CA)
    amb.resetar_banco()
    interfaces = {"clientes": amb.interface_clientes(), "servidores": amb.interface_servidores()}

    passo("Antes: testando as conexões sem firewall (captura nos dois lados do gateway)")
    antes = fase("antes", interfaces)

    passo("Depois: aplicando o firewall SEGURO (política DROP + regras da tabela)")
    amb.subir("seguro", "seguro", "https")
    amb.aguardar_portal(BASE, CA)
    amb.resetar_banco()
    interfaces = {"clientes": amb.interface_clientes(), "servidores": amb.interface_servidores()}
    ulogd = amb.executar("gateway", "pgrep", "-x", "ulogd", check=False).returncode == 0
    if ulogd:
        ok(f"ulogd2 gravando os bloqueios em {LOG_BLOQUEIOS}")
    else:
        aviso("ulogd2 não está rodando no gateway; os bloqueios não serão registrados")

    passo("Depois: conferindo que o portal continua funcionando")
    clientes = {perfil: amb.executar_cliente(perfil, BASE, CA, exigir=False) for perfil in amb.DADOS["clientes"]}
    amb.salvar_json(ARQ["clientes"], clientes)

    passo("Depois: testando as conexões com o firewall (captura nos dois lados do gateway)")
    depois = fase("depois", interfaces)

    passo("Coletando regras aplicadas, contadores e registros de bloqueio")
    salvo = amb.executar("gateway", "iptables-save", "-c", "-t", "filter").stdout
    listagem = amb.executar("gateway", "iptables", "-L", "-v", "-n", "-x", "--line-numbers").stdout
    amb.salvar_texto(ARQ["iptables"], f"# iptables-save -c -t filter (gerado em {amb.agora()})\n\n{salvo}\n"
                                      f"# iptables -L -v -n -x --line-numbers\n\n{listagem}")
    regras = ler_regras(salvo, interfaces)
    amb.salvar_texto(ARQ["regras"], documento_regras(regras, interfaces))
    ok(f"tabela de regras ({len(regras['regras'])} linhas) em {amb.relativo(ARQ['regras'])}")

    inicio_matriz, fim_matriz = depois["log"]
    linhas_fase = linhas_log()[inicio_matriz:]
    amb.salvar_texto(ARQ["bloqueios"], "\n".join(linhas_fase) + ("\n" if linhas_fase else ""))
    bloqueios = []
    for i, linha in enumerate(linhas_fase):
        b = ler_bloqueio(linha)
        if b:
            b["durante_testes"] = i < fim_matriz - inicio_matriz  # o resto veio da varredura nmap
            bloqueios.append(b)
    ok(f"{len(bloqueios)} registros de bloqueio em {amb.relativo(ARQ['bloqueios'])}")
    amb.salvar_texto(ARQ["varredura"], "".join(
        f"===== {nome_fase}: nmap a partir de {perfil} =====\n{v['saida']}\n"
        for nome_fase, f in (("antes (firewall aberto)", antes), ("depois (firewall seguro)", depois))
        for perfil, v in f["varredura"].items()))

    passo("Dissecando as capturas e conferindo os resultados")
    arquivos = [f"modulo4_{n}_{lado_rede}.pcap" for n in ("antes", "depois") for lado_rede in ("clientes", "servidores")]
    capturas = analisar_capturas(arquivos)
    da_matriz = [b for b in bloqueios if b["durante_testes"]]
    for nome_fase, f in (("antes", antes), ("depois", depois)):
        for r in f["testes"]:
            r["rastro"] = rastro(r, nome_fase, capturas)
            r["bloqueios"] = bloqueios_do_teste(r, da_matriz) if nome_fase == "depois" else []
            for b in r["bloqueios"]:
                b["teste"] = r["id"]
    amb.salvar_json(ARQ["bloqueios_json"], bloqueios)
    amb.salvar_json(ARQ["testes"], {"antes": antes["testes"], "depois": depois["testes"]})
    verificacoes = verificar(antes, depois, regras, bloqueios, clientes, ulogd)
    for v in verificacoes:
        verificacao(v)

    passo("Registrando as evidências")
    amb.registrar_rotas(ARQ["rotas"], ["cliente_func", "cliente_rh", "gateway", "web", "app"])
    resumo = {
        "modulo": 4,
        "titulo": "Firewall, controle de acesso e monitoramento",
        "gerado_em": amb.agora(),
        "resultado": "sucesso" if all(v["ok"] for v in verificacoes) else "falha",
        "redes_isoladas": isoladas,
        "interfaces": interfaces,
        "capturas": [
            {**f["capturas"][lado_rede], "arquivo": amb.relativo(amb.CAPTURAS / f"modulo4_{n}_{lado_rede}.pcap"),
             "sha256": amb.sha256(amb.CAPTURAS / f"modulo4_{n}_{lado_rede}.pcap")}
            for n, f in (("antes", antes), ("depois", depois)) for lado_rede in ("clientes", "servidores")
        ],
        "politicas": regras["politicas"],
        "bloqueios_por_prefixo": dict(Counter(b["prefixo"] for b in bloqueios)),
        "verificacoes": verificacoes,
        "arquivos": [amb.relativo(p) for p in ARQ.values()],
    }
    amb.salvar_json(ARQ["resumo"], resumo)
    amb.salvar_texto(ARQ["relatorio"], relatorio(resumo, antes, depois, regras, bloqueios, clientes))

    if resumo["resultado"] != "sucesso":
        raise FalhaLab(f"Alguma verificação do Módulo 4 falhou. Veja {amb.relativo(ARQ['relatorio'])}.")
    print("\nMódulo 4 concluído com sucesso. O ambiente continua com o firewall SEGURO ativo.")
    print(f"  Tabela de regras:      {amb.relativo(ARQ['regras'])}")
    print(f"  Registros de bloqueio: {amb.relativo(ARQ['bloqueios'])}")
    print(f"  Relatório:             {amb.relativo(ARQ['relatorio'])}")
    print("  Abra no Wireshark:     captures/modulo4_depois_clientes.pcap e captures/modulo4_depois_servidores.pcap")
    return resumo
