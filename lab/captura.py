"""Captura de tráfego com tcpdump no monitor_sniffer e análise dos pcaps com scapy."""
from __future__ import annotations

import re
import time
from contextlib import contextmanager

from . import ambiente as amb
from .saida import FalhaLab, ok


@contextmanager
def capturar(arquivo: str, filtro: str, interface: str):
    """Roda o tcpdump durante o bloco `with`. Ao sair, preenche resultado["pacotes"].

    O tcpdump roda num container avulso do monitor_sniffer, que compartilha a rede
    do gateway; assim ele enxerga todo o tráfego entre clientes e servidor.
    """
    r = amb.compose("run", "-d", "--no-deps", "monitor_sniffer",
                    "tcpdump", "-i", interface, "-nn", "-U", "-w", f"/captures/{arquivo}", filtro)
    container = r.stdout.strip().splitlines()[-1]
    resultado = {"arquivo": arquivo, "filtro": filtro, "interface": interface, "pacotes": 0}
    try:
        logs = ""
        for _ in range(100):
            logs = amb.docker("logs", container, check=False).stderr
            if "listening on" in logs:
                break
            time.sleep(0.1)
        else:
            raise FalhaLab(f"O tcpdump não iniciou em 10 s. Saída do container:\n{logs}")
        ok(f"tcpdump escutando em {interface} (filtro: {filtro})")

        yield resultado

        time.sleep(1)  # deixa os últimos pacotes (FIN/ACK) chegarem
        amb.docker("stop", "-t", "5", container)
        logs = amb.docker("logs", container).stderr
        capturados = re.findall(r"(\d+) packets? captured", logs)
        resultado["pacotes"] = int(capturados[-1]) if capturados else 0
        if resultado["pacotes"] == 0:
            raise FalhaLab(f"O tcpdump terminou sem capturar pacotes. Saída do container:\n{logs}")
        ok(f"captura encerrada: {resultado['pacotes']} pacotes em captures/{arquivo}")
    finally:
        amb.docker("rm", "-f", container, check=False)


def analisar(arquivo: str, segredos: list[str]) -> dict:
    """Disseca o pcap dentro do monitor_sniffer (scapy) e devolve o JSON da análise."""
    comando = ["python", "/analise/analisar_pcap.py", f"/captures/{arquivo}"]
    for segredo in segredos:
        comando += ["--segredo", segredo]
    dados, codigo = amb.executar_json("monitor_sniffer", *comando)
    if codigo != 0:
        raise FalhaLab(f"A análise de captures/{arquivo} falhou.")
    ok(f"captura dissecada: {dados['conexoes']} conexões TCP, {dados['bytes_carga']} bytes de carga")
    return dados
