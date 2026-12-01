"""Comparativo HTTP x HTTPS a partir das evidências já geradas (não captura nada)."""
from __future__ import annotations

import json

from . import ambiente as amb
from .saida import FalhaLab, ok

DESTINO = amb.LOGS / "comparativo_http_https.md"


def carregar(numero: int) -> dict:
    caminho = amb.LOGS / f"modulo{numero}_resumo.json"
    if not caminho.exists():
        raise FalhaLab(f"Evidência ausente: {amb.relativo(caminho)}. Rode 'python3 -m lab modulo{numero}'.")
    resumo = json.loads(caminho.read_text(encoding="utf-8"))
    if resumo["resultado"] != "sucesso":
        raise FalhaLab(f"O Módulo {numero} não terminou com sucesso; rode-o novamente.")
    pcap = amb.RAIZ / resumo["pcap"]["arquivo"]
    if not pcap.exists() or amb.sha256(pcap) != resumo["pcap"]["sha256"]:
        raise FalhaLab(f"{resumo['pcap']['arquivo']} não corresponde ao hash registrado no resumo do Módulo {numero}.")
    return resumo


def detalhe(resumo: dict, trecho: str) -> str:
    for v in resumo["verificacoes"]:
        if trecho in v["item"] and v["ok"]:
            return str(v.get("detalhe") or "sim").splitlines()[0][:90].replace("|", "\\|")
    return "—"


def executar() -> None:
    http, https = carregar(1), carregar(2)
    tls = https["tls"]
    linhas = [
        "# Comparativo HTTP x HTTPS",
        "",
        f"Gerado em {amb.agora()} a partir de `{http['pcap']['arquivo']}` e `{https['pcap']['arquivo']}` "
        "(hashes conferidos com os resumos de cada módulo).",
        "",
        "| O que o observador da rede vê | HTTP (Módulo 1) | HTTPS (Módulo 2) |",
        "|---|---|---|",
        f"| Usuário e senha no login | legível: `{detalhe(http, '[cliente_func] usuário e senha')}` | cifrado |",
        f"| Cookie de sessão | legível: `{detalhe(http, '[cliente_func] cookie de sessão')[:60]}` | cifrado |",
        f"| Holerite do funcionário | legível: {detalhe(http, '[cliente_func] holerite')} | cifrado |",
        f"| Folha salarial completa (RH) | legível: {detalhe(http, 'folha salarial completa')} | cifrado |",
        f"| Edição da folha pelo RH | legível: `{detalhe(http, 'edição da folha')}` | cifrado |",
        "| Caminhos, métodos e cabeçalhos HTTP | legíveis | cifrados |",
        f"| Nome do servidor | cabeçalho Host | SNI do ClientHello: {', '.join(tls['sni'])} |",
        "| IPs e portas | visíveis | visíveis |",
        "| Tamanho e horário dos pacotes | visíveis | visíveis |",
        f"| Versão / cifra | — | {', '.join(tls['versoes_negociadas'])} / {', '.join(tls['cifras_negociadas'])} |",
        f"| Certificado do servidor na captura | — | {'visível' if tls['certificado_em_claro'] else 'não (cifrado no TLS 1.3)'} |",
        f"| Entropia da carga (bits/byte) | {http['entropia_carga']} | {https['entropia_carga']} |",
        f"| Pacotes capturados | {http['pcap']['pacotes']} | {https['pcap']['pacotes']} |",
        "",
        "Conclusão: com TLS, quem observa a rede deixa de ler credenciais, sessão e salários, "
        "mas continua vendo quem fala com quem, quando, quanto e o nome do servidor (SNI).",
        "",
    ]
    amb.salvar_texto(DESTINO, "\n".join(linhas))
    ok(f"comparativo gerado em {amb.relativo(DESTINO)}")
