"""Módulo 2 - Criptografia, certificados e comunicação segura (HTTPS/TLS).

Repete o mesmo fluxo do Módulo 1 (login, consulta e edição) sobre HTTPS e mostra, a
partir do pcap, que o conteúdo deixa de ser legível: só sobram metadados (IPs, portas,
SNI, versão e cifra do TLS). Também valida o certificado do servidor e testa os casos
em que a validação deve falhar.
"""
from __future__ import annotations

from collections import Counter

from . import ambiente as amb
from . import comparar
from .captura import analisar, capturar
from .saida import FalhaLab, Passos, aviso, ok, verificacao

PCAP = "modulo2_https.pcap"
BASE = f"https://{amb.HOST}"
CA = "/certs/ca.crt"
CHAVES_TLS = "modulo2_chaves_tls.log"  # SSLKEYLOGFILE, para decifrar no Wireshark
ARQ = {
    "analise": amb.LOGS / "modulo2_analise.json",
    "clientes": amb.LOGS / "modulo2_clientes.json",
    "certificado": amb.LOGS / "modulo2_certificado.json",
    "rotas": amb.LOGS / "modulo2_rotas.txt",
    "resumo": amb.LOGS / "modulo2_resumo.json",
    "relatorio": amb.LOGS / "modulo2_relatorio.md",
}
# Valores que estavam legíveis no HTTP e não podem aparecer na captura HTTPS.
TEXTOS_HTTP = ["POST /api/login", "/api/holerite", "salario_bruto", "session_id", "Set-Cookie", "nginx/"]


def resumo_tls(analise: dict) -> dict:
    fluxos = [f["tls"] for f in analise["fluxos"] if f["protocolo"] == "tls"]
    def unicos(chave, campo):
        return sorted({str(v) for t in fluxos for v in (t.get(chave) or {}).get(campo, []) or []})
    versoes = Counter(t["server_hello"]["versao"] for t in fluxos if t.get("server_hello"))
    cifras = Counter(t["server_hello"]["cifra"] for t in fluxos if t.get("server_hello"))
    dados_app = sum(t[lado]["bytes_dados_aplicacao"] for t in fluxos for lado in ("cliente_servidor", "servidor_cliente"))
    entropias = [t[lado]["entropia_dados_aplicacao"] for t in fluxos
                 for lado in ("cliente_servidor", "servidor_cliente") if t[lado]["bytes_dados_aplicacao"] > 256]
    return {
        "conexoes_tls": len(fluxos),
        "sni": unicos("client_hello", "sni"),
        "alpn": unicos("client_hello", "alpn"),
        "versoes_negociadas": dict(versoes),
        "cifras_negociadas": dict(cifras),
        "certificado_em_claro": any(t["certificado_em_claro"] for t in fluxos),
        "bytes_dados_aplicacao": dados_app,
        "entropia_dados_aplicacao_min": min(entropias) if entropias else None,
    }


def verificar(analise: dict, tls: dict, clientes: dict, certificado: dict) -> list[dict]:
    itens: list[dict] = []

    def item(nome: str, achou: bool, detalhe: str = "", categoria: str = "protecao") -> None:
        itens.append({"item": nome, "ok": bool(achou), "detalhe": detalhe, "categoria": categoria})

    http = [f for f in analise["fluxos"] if f["protocolo"] == "http"]
    item("nenhuma requisição ou resposta HTTP legível na captura", not http,
         f"{len(http)} conexões HTTP em claro" if http else
         f"{tls['conexoes_tls']} conexões, todas TLS")

    for s in analise["segredos"]:
        item(f"ausente na captura: {s['valor'][:40]}", not s["encontrado"])

    entropia = tls["entropia_dados_aplicacao_min"]
    item("carga cifrada com aparência aleatória (entropia > 7,5 bits/byte)",
         entropia is not None and entropia > 7.5,
         f"{tls['bytes_dados_aplicacao']} bytes de application_data; menor entropia por sentido: {entropia}")

    item("metadado visível: nome do servidor no SNI do ClientHello", amb.HOST in tls["sni"],
         f"SNI: {', '.join(tls['sni'])}; ALPN: {', '.join(tls['alpn']) or '—'}", categoria="metadado")
    item("metadado visível: versão e cifra negociadas no ServerHello", tls["versoes_negociadas"],
         f"versão: {tls['versoes_negociadas']}; cifra: {tls['cifras_negociadas']}", categoria="metadado")
    item("certificado do servidor não aparece em claro (TLS 1.3 cifra a mensagem Certificate)",
         not tls["certificado_em_claro"] or "TLS 1.3" not in tls["versoes_negociadas"],
         "visível na captura" if tls["certificado_em_claro"] else "não visível na captura",
         categoria="metadado")

    for perfil, dados in clientes.items():
        item(f"[{perfil}] fluxo completo sobre HTTPS com o resultado esperado em cada passo",
             dados["sucesso"], " | ".join(f"{p['metodo']} {p['caminho']} {p['status']}" for p in dados["passos"]),
             categoria="funcional")

    for caso in certificado["casos"]:
        detalhe = caso.get("erro") or (
            f"{caso['conexao']['versao']} {caso['conexao']['cifra']}; "
            f"sujeito {caso['conexao']['certificado']['sujeito']}" if caso.get("conexao") else "")
        item(f"validação do certificado: {caso['caso']} -> {caso['obtido']} (esperado: {caso['esperado']})",
             caso["ok"], detalhe, categoria="certificado")
    return itens


def relatorio(resumo: dict, tls: dict, certificado: dict) -> str:
    valido = next((c for c in certificado["casos"] if c.get("conexao")), None)
    linhas = [
        "# Módulo 2 - HTTPS com TLS",
        "",
        f"Gerado em {resumo['gerado_em']}. Resultado: **{resumo['resultado']}**.",
        "",
        f"- Captura: `{resumo['pcap']['arquivo']}` ({resumo['pcap']['pacotes']} pacotes, "
        f"interface `{resumo['pcap']['interface']}`, filtro `{resumo['pcap']['filtro']}`)",
        f"- SHA-256: `{resumo['pcap']['sha256']}`",
        f"- Chaves de sessão TLS (para decifrar no Wireshark): `{resumo['chaves_tls'] or 'não geradas'}`",
        "",
        "## Handshake observado na captura",
        "",
        f"- Conexões TLS: {tls['conexoes_tls']}",
        f"- SNI (em claro): {', '.join(tls['sni'])}",
        f"- ALPN (em claro): {', '.join(tls['alpn']) or '—'}",
        f"- Versão negociada: {tls['versoes_negociadas']}",
        f"- Cifra negociada: {tls['cifras_negociadas']}",
        f"- Certificado visível na captura: {'sim' if tls['certificado_em_claro'] else 'não'}",
        f"- Dados de aplicação: {tls['bytes_dados_aplicacao']} bytes, "
        f"entropia mínima {tls['entropia_dados_aplicacao_min']} bits/byte",
        "",
    ]
    if valido:
        c = valido["conexao"]["certificado"]
        linhas += [
            "## Certificado apresentado pelo servidor (visto pelo cliente)",
            "",
            f"- Sujeito: `{c['sujeito']}`",
            f"- Emissor: `{c['emissor']}`",
            f"- Nomes alternativos (SAN): {', '.join(c['nomes_alternativos'])}",
            f"- Validade: {c['valido_de']} até {c['valido_ate']}",
            f"- Chave pública: {c['chave_publica']}; assinatura: {c['algoritmo_assinatura']}",
            f"- SHA-256: `{c['sha256']}`",
            f"- CA do laboratório: `{certificado['ca_laboratorio']['sujeito']}` "
            f"(SHA-256 `{certificado['ca_laboratorio']['sha256']}`)",
            "",
        ]
    linhas += ["## Verificações", ""]
    for v in resumo["verificacoes"]:
        linhas.append(f"- {'✔' if v['ok'] else '✘'} {v['item']}")
        if v.get("detalhe"):
            linhas.append(f"    - `{str(v['detalhe'])[:240]}`")
    linhas.append("")
    return "\n".join(linhas)


def executar() -> dict:
    passo = Passos(8)

    passo("Preparando o ambiente e os certificados")
    isoladas = amb.preparar()
    amb.garantir_certificados()

    passo("Subindo os containers em modo seguro (HTTPS, firewall aberto)")
    amb.subir("seguro", "aberto", "https")
    amb.aguardar_portal(BASE, CA)
    amb.resetar_banco()

    passo("Capturando o tráfego enquanto os clientes usam o portal por HTTPS")
    interface = amb.interface_clientes()
    chaves = f"/evidencias/logs/{CHAVES_TLS}"
    amb.executar("cliente_func", "rm", "-f", chaves)
    clientes = {}
    with capturar(PCAP, "tcp port 443", interface) as cap:
        for perfil in amb.DADOS["clientes"]:
            clientes[perfil] = amb.executar_cliente(perfil, BASE, CA, env={"SSLKEYLOGFILE": chaves})
    amb.salvar_json(ARQ["clientes"], clientes)
    arquivo_chaves = amb.LOGS / CHAVES_TLS
    if arquivo_chaves.exists():
        ok(f"chaves de sessão TLS gravadas em {amb.relativo(arquivo_chaves)} (Wireshark > TLS > Pre-Master-Secret log)")
    else:
        aviso("o cliente não gravou o SSLKEYLOGFILE; a captura não poderá ser decifrada no Wireshark")

    passo("Dissecando a captura (scapy no monitor_sniffer)")
    segredos = [v for c in amb.DADOS["clientes"].values() for v in (c["usuario"], c["senha"])]
    segredos += [c["token_sessao"] for c in clientes.values() if c["token_sessao"]]
    segredos += TEXTOS_HTTP
    analise = analisar(PCAP, segredos)
    amb.salvar_json(ARQ["analise"], analise)
    tls = resumo_tls(analise)

    passo("Validando o certificado do servidor")
    certificado, _ = amb.executar_json("cliente_func", "python", "/tests/tls_info.py",
                                       "--host", amb.HOST, "--cacert", CA)
    amb.salvar_json(ARQ["certificado"], certificado)
    ok("validação do certificado registrada")

    passo("Conferindo o que a captura HTTPS revela")
    verificacoes = verificar(analise, tls, clientes, certificado)
    for v in verificacoes:
        verificacao(v)

    passo("Registrando as evidências")
    amb.registrar_rotas(ARQ["rotas"], ["cliente_func", "cliente_rh", "gateway", "web", "app"])
    pcap = amb.CAPTURAS / PCAP
    resumo = {
        "modulo": 2,
        "titulo": "HTTPS com TLS",
        "gerado_em": amb.agora(),
        "resultado": "sucesso" if all(v["ok"] for v in verificacoes) else "falha",
        "redes_isoladas": isoladas,
        "pcap": {**cap, "arquivo": amb.relativo(pcap), "sha256": amb.sha256(pcap)},
        "entropia_carga": analise["entropia_carga_total"],
        "tls": tls,
        "chaves_tls": amb.relativo(arquivo_chaves) if arquivo_chaves.exists() else None,
        "verificacoes": verificacoes,
        "arquivos": [amb.relativo(p) for p in ARQ.values()],
    }
    amb.salvar_json(ARQ["resumo"], resumo)
    amb.salvar_texto(ARQ["relatorio"], relatorio(resumo, tls, certificado))

    passo("Comparando com o Módulo 1")
    if (amb.LOGS / "modulo1_resumo.json").exists():
        comparar.executar()
    else:
        aviso("Sem evidências do Módulo 1; rode 'python3 -m lab modulo1' e depois 'python3 -m lab comparar'.")

    if resumo["resultado"] != "sucesso":
        raise FalhaLab(f"Alguma verificação do Módulo 2 falhou. Veja {amb.relativo(ARQ['relatorio'])}.")
    print("\nMódulo 2 concluído com sucesso.")
    print(f"  Abra no Wireshark:  {resumo['pcap']['arquivo']}")
    print(f"  Relatório:          {amb.relativo(ARQ['relatorio'])}")
    return resumo
