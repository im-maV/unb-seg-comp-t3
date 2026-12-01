"""Rotas administrativas do RH: log de auditoria."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from auth import exige_papel
from database import get_db
from models import Auditoria

router = APIRouter(prefix="/api", tags=["administração"])


@router.get("/auditoria")
def auditoria(
    limite: int = Query(default=30, ge=1, le=200),
    _=Depends(exige_papel("rh")),
    db: Session = Depends(get_db),
):
    registros = db.scalars(select(Auditoria).order_by(Auditoria.id.desc()).limit(limite)).all()
    return [
        {
            "quando": r.quando.isoformat(timespec="seconds") + "Z",
            "usuario": r.usuario,
            "ip": r.ip,
            "acao": r.acao,
            "detalhe": r.detalhe,
        }
        for r in registros
    ]
