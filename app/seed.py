"""Cria as tabelas e popula o banco com dados FICTÍCIOS. Nunca usar dados reais.

Uso:  python seed.py            # cria e popula só se o banco estiver vazio
      python seed.py --reset    # apaga tudo e recria (usado pelos experimentos)

Os usuários e senhas abaixo precisam bater com clients/tests/dados_demo.json.
"""
import argparse

from sqlalchemy import select

import hmac_tools
from auth import agora, hash_senha
from database import Base, SessionLocal, engine
from models import Holerite, Usuario

# usuario, nome, cargo, papel, senha, salário bruto (centavos), descontos (centavos)
USUARIOS = [
    ("ana.silva", "Ana Silva", "Analista de Sistemas", "funcionario", "AcessoPortal2026", 720000, 158400),
    ("bruno.souza", "Bruno Souza", "Técnico de Suporte", "funcionario", "SuporteTI2026", 410000, 61500),
    ("diego.lima", "Diego Lima", "Desenvolvedor", "funcionario", "CodigoLimpo2026", 890000, 204700),
    ("carla.mendes", "Carla Mendes", "Analista de RH", "rh", "GestaoRH2026", 680000, 142800),
]
COMPETENCIAS = ["2026-10", "2026-11"]


def popular() -> None:
    with SessionLocal() as db:
        if db.scalar(select(Usuario.id).limit(1)) is not None:
            print("[seed] banco já populado; nada a fazer")
            return
        for usuario, nome, cargo, papel, senha, bruto, descontos in USUARIOS:
            conta = Usuario(usuario=usuario, nome=nome, cargo=cargo, papel=papel, senha_hash=hash_senha(senha))
            db.add(conta)
            db.flush()
            for competencia in COMPETENCIAS:
                h = Holerite(
                    usuario_id=conta.id,
                    competencia=competencia,
                    salario_bruto_centavos=bruto,
                    descontos_centavos=descontos,
                    hmac="",
                    atualizado_em=agora(),
                    atualizado_por="seed",
                )
                db.add(h)
                db.flush()  # gera o id, que faz parte da mensagem assinada
                hmac_tools.assinar_holerite(h)
        db.commit()
        print(f"[seed] {len(USUARIOS)} usuários e {len(USUARIOS) * len(COMPETENCIAS)} holerites criados")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reset", action="store_true", help="apaga e recria todas as tabelas")
    args = parser.parse_args()
    if args.reset:
        Base.metadata.drop_all(engine)
        print("[seed] tabelas apagadas")
    Base.metadata.create_all(engine)
    popular()


if __name__ == "__main__":
    main()
