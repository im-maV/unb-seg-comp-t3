"""Mensagens no terminal e o erro padrão dos experimentos."""
import sys


class FalhaLab(Exception):
    """Falha esperada de um experimento: mostrada ao usuário sem traceback."""


class Passos:
    def __init__(self, total: int):
        self.total = total
        self.atual = 0

    def __call__(self, titulo: str) -> None:
        self.atual += 1
        print(f"\n[{self.atual}/{self.total}] {titulo}", flush=True)


def info(msg: str) -> None:
    print(f"         {msg}", flush=True)


def ok(msg: str) -> None:
    print(f"  [ok]   {msg}", flush=True)


def aviso(msg: str) -> None:
    print(f"  [!]    {msg}", flush=True)


def erro(msg: str) -> None:
    print(f"  [ERRO] {msg}", file=sys.stderr, flush=True)


def verificacao(item: dict) -> None:
    """Imprime uma verificação {item, ok, detalhe}."""
    marca = "  [ok]  " if item["ok"] else "  [FALHOU]"
    print(f"{marca} {item['item']}", flush=True)
    if item.get("detalhe"):
        for linha in str(item["detalhe"]).splitlines()[:4]:
            print(f"           | {linha[:150]}", flush=True)
