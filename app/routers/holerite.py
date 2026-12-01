"""Rotas de holerite.

GET  /api/holerite        qualquer usuário logado: somente os próprios holerites
GET  /api/holerites       papel rh: folha salarial completa
GET  /api/holerites/{id}  papel rh, ou o dono do holerite (proteção contra IDOR)
POST /api/holerites/{id}  papel rh: edita salário bruto e descontos e reassina com HMAC
"""
from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

import hmac_tools
from auth import agora, exige_papel, registrar, usuario_atual
from database import get_db
from models import Holerite, Usuario

router = APIRouter(prefix="/api", tags=["holerites"])


def _reais(centavos: int) -> float:
    return round(centavos / 100, 2)


def _centavos(valor: Decimal) -> int:
    return int((valor * 100).to_integral_value())


def serializar(h: Holerite) -> dict:
    return {
        "id": h.id,
        "usuario": h.usuario.usuario,
        "nome": h.usuario.nome,
        "cargo": h.usuario.cargo,
        "competencia": h.competencia,
        "salario_bruto": _reais(h.salario_bruto_centavos),
        "descontos": _reais(h.descontos_centavos),
        "salario_liquido": _reais(h.liquido_centavos),
        "hmac": h.hmac,
        "integridade_ok": hmac_tools.verificar_holerite(h),
        "atualizado_em": h.atualizado_em.isoformat(timespec="seconds") + "Z",
        "atualizado_por": h.atualizado_por,
    }


def _consulta():
    return select(Holerite).options(joinedload(Holerite.usuario))


@router.get("/holerite")
def meus_holerites(conta: Usuario = Depends(usuario_atual), db: Session = Depends(get_db)):
    itens = db.scalars(
        _consulta().where(Holerite.usuario_id == conta.id).order_by(Holerite.competencia.desc())
    ).all()
    return [serializar(h) for h in itens]


@router.get("/holerites")
def folha_salarial(_: Usuario = Depends(exige_papel("rh")), db: Session = Depends(get_db)):
    itens = db.scalars(
        _consulta().join(Holerite.usuario).order_by(Holerite.competencia.desc(), Usuario.nome)
    ).all()
    return [serializar(h) for h in itens]


@router.get("/holerites/{holerite_id}")
def ver_holerite(holerite_id: int, conta: Usuario = Depends(usuario_atual), db: Session = Depends(get_db)):
    h = db.scalar(_consulta().where(Holerite.id == holerite_id))
    # Para quem não é dono nem RH, a resposta é a mesma de um id inexistente:
    # assim não dá para descobrir quais ids existem.
    if h is None or (conta.papel != "rh" and h.usuario_id != conta.id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Holerite não encontrado.")
    return serializar(h)


class EdicaoHolerite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    salario_bruto: Decimal = Field(ge=0, le=1_000_000, max_digits=9, decimal_places=2)
    descontos: Decimal = Field(ge=0, le=1_000_000, max_digits=9, decimal_places=2)

    @model_validator(mode="after")
    def _descontos_validos(self):
        if self.descontos > self.salario_bruto:
            raise ValueError("Os descontos não podem ser maiores que o salário bruto.")
        return self


@router.post("/holerites/{holerite_id}")
def editar_holerite(
    holerite_id: int,
    dados: EdicaoHolerite,
    request: Request,
    conta: Usuario = Depends(exige_papel("rh")),
    db: Session = Depends(get_db),
):
    h = db.scalar(_consulta().where(Holerite.id == holerite_id))
    if h is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Holerite não encontrado.")

    antes = f"{_reais(h.salario_bruto_centavos)}/{_reais(h.descontos_centavos)}"
    h.salario_bruto_centavos = _centavos(dados.salario_bruto)
    h.descontos_centavos = _centavos(dados.descontos)
    h.atualizado_em = agora()
    h.atualizado_por = conta.usuario
    hmac_tools.assinar_holerite(h)
    db.commit()

    depois = f"{_reais(h.salario_bruto_centavos)}/{_reais(h.descontos_centavos)}"
    registrar(
        db, request, conta.usuario, "editar_holerite",
        f"holerite {h.id} ({h.usuario.usuario} {h.competencia}) bruto/descontos {antes} -> {depois}",
    )
    return serializar(h)
