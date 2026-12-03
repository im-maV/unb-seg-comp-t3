"""CLI do laboratório: python3 -m lab <comando>."""

import argparse
import json
import sys

from . import ambiente as amb
from . import comparar, modulo1, modulo2, modulo3, modulo4
from .captura import analisar, capturar
from .saida import FalhaLab, erro, ok


def cmd_up(args) -> None:
    amb.preparar()
    if args.nginx == "https":
        amb.garantir_certificados()
    amb.subir(args.modo, args.firewall, args.nginx)


def cmd_captura(args) -> None:
    amb.preparar()
    interface = args.interface or amb.interface_clientes()
    with capturar(f"{args.nome}.pcap", args.filtro, interface):
        print("Capturando... pressione Ctrl+C para encerrar.", flush=True)
        try:
            while True:
                input()
        except (KeyboardInterrupt, EOFError):
            print()


def cmd_analisar(args) -> None:
    print(
        json.dumps(analisar(args.arquivo, args.segredo), ensure_ascii=False, indent=2)
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m lab", description="Experimentos do Trabalho 3 (CIC0201)."
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    sub.add_parser(
        "modulo1", help="HTTP sem criptografia: captura e exposição de dados"
    ).set_defaults(func=lambda a: modulo1.executar())
    sub.add_parser(
        "modulo2", help="HTTPS/TLS: captura, certificado e comparativo"
    ).set_defaults(func=lambda a: modulo2.executar())
    sub.add_parser(
        "modulo3", help="autenticação, autorização e integridade HMAC"
    ).set_defaults(func=lambda a: modulo3.executar())
    sub.add_parser(
        "modulo4",
        help="firewall: tabela de regras, conexões permitidas x bloqueadas e registros de bloqueio",
    ).set_defaults(func=lambda a: modulo4.executar())
    sub.add_parser(
        "comparar", help="gera o comparativo HTTP x HTTPS das evidências existentes"
    ).set_defaults(func=lambda a: comparar.executar())

    p = sub.add_parser("certs", help="gera a CA e o certificado do servidor em certs/")
    p.add_argument(
        "--forcar", action="store_true", help="gera de novo mesmo se já existirem"
    )
    p.set_defaults(func=lambda a: (amb.preparar(), amb.garantir_certificados(a.forcar)))

    p = sub.add_parser(
        "up", help="sobe o ambiente num modo escolhido (exploração manual)"
    )
    p.add_argument(
        "--modo", choices=["inseguro", "seguro"], default="inseguro", help="modo do app"
    )
    p.add_argument("--firewall", choices=["aberto", "seguro"], default="aberto")
    p.add_argument("--nginx", choices=["http", "https"], default="http")
    p.set_defaults(func=cmd_up)

    sub.add_parser("down", help="derruba os containers").set_defaults(
        func=lambda a: amb.descer()
    )
    sub.add_parser(
        "reset-db", help="recria o banco com os dados fictícios"
    ).set_defaults(func=lambda a: amb.resetar_banco())

    p = sub.add_parser(
        "captura", help="captura manual até Ctrl+C (arquivo em captures/<nome>.pcap)"
    )
    p.add_argument("nome")
    p.add_argument("filtro", nargs="?", default="tcp", help="filtro BPF (padrão: tcp)")
    p.add_argument(
        "--interface", help="padrão: interface do gateway na rede de clientes"
    )
    p.set_defaults(func=cmd_captura)

    p = sub.add_parser("analisar", help="disseca um pcap de captures/ e imprime o JSON")
    p.add_argument("arquivo", help="nome do arquivo dentro de captures/")
    p.add_argument("--segredo", action="append", default=[])
    p.set_defaults(func=cmd_analisar)

    args = parser.parse_args()
    try:
        args.func(args)
    except FalhaLab as e:
        erro(str(e))
        return 1
    except KeyboardInterrupt:
        erro("interrompido")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
