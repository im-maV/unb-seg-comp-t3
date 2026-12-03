"""Acesso ao Docker Compose e operações comuns sobre o ambiente do laboratório."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
from datetime import datetime
from pathlib import Path

from .saida import FalhaLab, aviso, info, ok

RAIZ = Path(__file__).resolve().parent.parent
LOGS = RAIZ / "evidencias" / "logs"
CAPTURAS = RAIZ / "captures"
CERTS = RAIZ / "certs"
DADOS = json.loads((RAIZ / "clients" / "tests" / "dados_demo.json").read_text(encoding="utf-8"))
HOST = DADOS["host"]
IP_GATEWAY_CLIENTES = "172.20.0.2"
IP_GATEWAY_SERVIDORES = "172.21.0.2"
ARQUIVOS_CERT = ("ca.crt", "ca.key", "server.crt", "server.key")
IMAGEM_CLIENTE = "rh-portal-cliente_func"  # nome que o Compose dá à imagem (projeto "rh-portal")


# Execução de comandos

def _rodar(cmd: list[str], env: dict | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    ambiente = os.environ.copy()
    ambiente["BUILDKIT_PROGRESS"] = "quiet"
    ambiente.update(env or {})
    try:
        return subprocess.run(cmd, cwd=RAIZ, env=ambiente, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise FalhaLab("Comando 'docker' não encontrado no PATH.") from None
    except subprocess.TimeoutExpired:
        raise FalhaLab(f"Tempo esgotado ({timeout} s): {' '.join(cmd)}") from None


def _checar(r: subprocess.CompletedProcess, descricao: str) -> subprocess.CompletedProcess:
    if r.returncode != 0:
        saida = (r.stdout + r.stderr).strip()
        raise FalhaLab(f"{descricao} falhou (código {r.returncode}):\n{saida}")
    return r


def docker(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = _rodar(["docker", *args], timeout=timeout)
    return _checar(r, f"docker {args[0]}") if check else r


def compose(*args: str, env: dict | None = None, check: bool = True, timeout: int = 600):
    r = _rodar(["docker", "compose", "--progress", "quiet", *args], env=env, timeout=timeout)
    return _checar(r, f"docker compose {args[0]}") if check else r


def executar(servico: str, *comando: str, env: dict | None = None, check: bool = True, timeout: int = 180):
    """docker compose exec -T <servico> <comando>"""
    variaveis = [arg for k, v in (env or {}).items() for arg in ("-e", f"{k}={v}")]
    return compose("exec", "-T", *variaveis, servico, *comando, check=check, timeout=timeout)


def executar_json(servico: str, *comando: str, env: dict | None = None, timeout: int = 180) -> tuple[dict, int]:
    """Executa um script que imprime JSON; devolve (dados, código de saída)."""
    r = executar(servico, *comando, env=env, check=False, timeout=timeout)
    try:
        return json.loads(r.stdout), r.returncode
    except json.JSONDecodeError:
        raise FalhaLab(f"Saída inesperada de '{' '.join(comando)}' em {servico}:\n"
                       f"{(r.stdout + r.stderr).strip()}") from None


# Evidências

def agora() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sha256(caminho: Path) -> str:
    h = hashlib.sha256()
    with caminho.open("rb") as f:
        for bloco in iter(lambda: f.read(1 << 16), b""):
            h.update(bloco)
    return h.hexdigest()


def relativo(caminho: Path) -> str:
    return caminho.relative_to(RAIZ).as_posix()


def salvar_json(caminho: Path, dados) -> Path:
    caminho.write_text(json.dumps(dados, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return caminho


def salvar_texto(caminho: Path, texto: str) -> Path:
    caminho.write_text(texto, encoding="utf-8")
    return caminho


# Preparação e ciclo de vida

def _segredos_placeholder(arquivo_env: Path) -> list[str]:
    nomes = []
    for linha in arquivo_env.read_text(encoding="utf-8").splitlines():
        if linha.lstrip().startswith("#") or "=" not in linha:
            continue
        nome, valor = linha.split("=", 1)
        valor = valor.split("#", 1)[0].strip().strip("\"'")
        if valor == "troque-me":
            nomes.append(nome.strip())
    return nomes


def preparar() -> bool:
    """Cria .env e pastas de saída; devolve se as redes internas estão isoladas."""
    arquivo_env = RAIZ / ".env"
    if not arquivo_env.exists():
        modelo = (RAIZ / ".env.example").read_text(encoding="utf-8")
        arquivo_env.write_text(re.sub("troque-me", lambda _: secrets.token_hex(32), modelo), encoding="utf-8")
        ok(".env criado a partir do .env.example, com segredos aleatórios")
    else:
        placeholders = _segredos_placeholder(arquivo_env)
        if placeholders:
            aviso(
                f".env ainda usa 'troque-me' em {', '.join(placeholders)}; "
                "troque esses valores por segredos aleatórios."
            )

    for pasta in (LOGS, CAPTURAS, CERTS):
        pasta.mkdir(parents=True, exist_ok=True)

    isolamento = os.environ.get("DOCKER_INTERNAL_NETWORKS")
    if isolamento is None:
        r = docker("info", "--format", "{{.OperatingSystem}}", check=False)
        if r.returncode != 0:
            raise FalhaLab("Não foi possível conectar ao Docker. Ele está em execução?")
        isolamento = "false" if "Docker Desktop" in r.stdout else "true"
    if isolamento not in {"true", "false"}:
        raise FalhaLab(f"DOCKER_INTERNAL_NETWORKS deve ser true ou false (valor atual: {isolamento}).")
    if isolamento == "true":
        info("Redes internas isoladas (sem acesso externo).")
    else:
        aviso("Redes sem isolamento total (limitação do Docker Desktop); registrar no relatório.")
    return isolamento == "true"


def subir(modo: str, firewall: str, nginx: str) -> None:
    compose("up", "-d", "--build", env={"MODE": modo, "FW_MODE": firewall, "NGINX_MODE": nginx})
    ok(f"containers em execução (app={modo}, firewall={firewall}, nginx={nginx})")


def descer() -> None:
    compose("down")
    ok("containers removidos (data/, captures/ e evidencias/ foram mantidos)")


def aguardar_portal(base: str, cacert: str | None = None) -> None:
    comando = ["python", "/tests/portal_cliente.py", "--saude", "--base", base]
    if cacert:
        comando += ["--cacert", cacert]
    dados, codigo = executar_json("cliente_func", *comando, timeout=90)
    if codigo != 0:
        raise FalhaLab(f"O portal não respondeu em {base}/api/health: {dados.get('erro')}")
    ok(f"portal respondendo em {base} (modo do app: {dados['resposta'].get('modo')})")


def resetar_banco() -> None:
    executar("app", "python", "seed.py", "--reset")
    ok("banco recriado com os dados fictícios iniciais")


def interface_com_ip(ip: str) -> str:
    """Interface do gateway que tem este IP (a ordem eth0/eth1 não é garantida)."""
    r = executar("gateway", "ip", "-o", "-4", "addr", "show")
    for linha in r.stdout.splitlines():
        partes = linha.split()
        if len(partes) >= 4 and partes[3].split("/")[0] == ip:
            return partes[1].split("@")[0]
    raise FalhaLab(f"Nenhuma interface do gateway tem o IP {ip}:\n{r.stdout}")


def interface_clientes() -> str:
    """Interface do gateway ligada à rede de clientes."""
    return os.environ.get("IFACE") or interface_com_ip(IP_GATEWAY_CLIENTES)


def interface_servidores() -> str:
    """Interface do gateway ligada à rede de servidores."""
    return interface_com_ip(IP_GATEWAY_SERVIDORES)


def registrar_rotas(destino: Path, servicos: list[str]) -> Path:
    partes = [f"Estado do ambiente (gerado em {agora()})", "", "=== docker compose ps ===",
              compose("ps").stdout.rstrip()]
    for servico in servicos:
        r = executar(servico, "ip", "route", check=False)
        partes += ["", f"=== {servico}: ip route ===", (r.stdout or r.stderr).rstrip()]
    salvar_texto(destino, "\n".join(partes) + "\n")
    ok(f"rotas registradas em {relativo(destino)}")
    return destino


# Clientes e certificados

def executar_cliente(perfil: str, base: str, cacert: str | None = None, env: dict | None = None,
                     exigir: bool = True) -> dict:
    comando = ["python", "/tests/portal_cliente.py", "--perfil", perfil, "--base", base]
    if cacert:
        comando += ["--cacert", cacert]
    dados, _ = executar_json(perfil, *comando, env=env)
    for passo in dados["passos"]:
        marca = "ok" if passo["ok"] else "FALHOU"
        info(f"{perfil}: {passo['metodo']} {passo['caminho']} -> {passo['status']} "
             f"(esperado {passo['esperado']}) [{marca}] {passo['acao']}")
    if not dados["sucesso"]:
        if not exigir:
            return dados
        raise FalhaLab(f"O fluxo do {perfil} não se comportou como esperado. {dados.get('erro') or ''}".strip())
    ok(f"fluxo do {perfil} ({dados['usuario']}) concluído")
    return dados


def garantir_certificados(forcar: bool = False) -> None:
    existentes = [a for a in ARQUIVOS_CERT if (CERTS / a).exists()]
    if len(existentes) == len(ARQUIVOS_CERT) and not forcar:
        info("certificados de laboratório já existem em certs/")
        return
    if existentes and not forcar:
        raise FalhaLab("Conjunto de certificados incompleto em certs/. Rode: python3 -m lab certs --forcar")
    CERTS.mkdir(parents=True, exist_ok=True)
    # Container avulso, sem rede, a partir da imagem do cliente (que tem a biblioteca cryptography).
    # Não usamos "compose run cliente_func" porque ele tentaria reutilizar o IP fixo do serviço.
    compose("build", "cliente_func", timeout=900)
    comando = ["run", "--rm", "--network", "none",
               "-v", f"{CERTS.as_posix()}:/out", "-v", f"{(RAIZ / 'clients' / 'tools').as_posix()}:/tools:ro",
               "--entrypoint", "python", IMAGEM_CLIENTE, "/tools/gen_certs.py", "/out"]
    if forcar:
        comando.append("--forcar")
    r = docker(*comando, timeout=300)
    ok(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "certificados gerados")
