"""Tabelas: usuários, holerites (com HMAC), sessões e log de auditoria."""
from datetime import datetime

from sqlalchemy import ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database import Base

PAPEIS = ("funcionario", "rh")


class Usuario(Base):
    __tablename__ = "usuarios"

    id: Mapped[int] = mapped_column(primary_key=True)
    usuario: Mapped[str] = mapped_column(String(64), unique=True)
    nome: Mapped[str] = mapped_column(String(120))
    cargo: Mapped[str] = mapped_column(String(120))
    papel: Mapped[str] = mapped_column(String(20))  # funcionario | rh
    senha_hash: Mapped[str] = mapped_column(String(255))  # Argon2id

    holerites: Mapped[list["Holerite"]] = relationship(back_populates="usuario")


class Holerite(Base):
    __tablename__ = "holerites"
    __table_args__ = (UniqueConstraint("usuario_id", "competencia"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    usuario_id: Mapped[int] = mapped_column(ForeignKey("usuarios.id"))
    competencia: Mapped[str] = mapped_column(String(7))  # AAAA-MM
    # Valores em centavos para evitar erros de arredondamento.
    salario_bruto_centavos: Mapped[int]
    descontos_centavos: Mapped[int]
    hmac: Mapped[str] = mapped_column(String(64))
    atualizado_em: Mapped[datetime]
    atualizado_por: Mapped[str | None] = mapped_column(String(64))

    usuario: Mapped[Usuario] = relationship(back_populates="holerites")

    @property
    def liquido_centavos(self) -> int:
        return self.salario_bruto_centavos - self.descontos_centavos


class Sessao(Base):
    __tablename__ = "sessoes"

    # Guardamos só o SHA-256 do token: um vazamento do banco não entrega sessões válidas.
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    usuario_id: Mapped[int] = mapped_column(ForeignKey("usuarios.id"))
    criada_em: Mapped[datetime]
    expira_em: Mapped[datetime]
    ip: Mapped[str] = mapped_column(String(45))

    usuario: Mapped[Usuario] = relationship()


class Auditoria(Base):
    __tablename__ = "auditoria"

    id: Mapped[int] = mapped_column(primary_key=True)
    quando: Mapped[datetime]
    usuario: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str] = mapped_column(String(45))
    acao: Mapped[str] = mapped_column(String(40))
    detalhe: Mapped[str] = mapped_column(String(500), default="")
