"""Rotas de login, logout e identificação do usuário logado."""
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import config
from auth import autenticar, criar_sessao, encerrar_sessao, ip_cliente, registrar, usuario_atual
from database import get_db
from models import Usuario

router = APIRouter(prefix="/api", tags=["autenticação"])


class Credenciais(BaseModel):
    usuario: str = Field(min_length=1, max_length=64)
    senha: str = Field(min_length=1, max_length=128)


def _perfil(conta: Usuario) -> dict:
    return {"usuario": conta.usuario, "nome": conta.nome, "cargo": conta.cargo, "papel": conta.papel}


@router.post("/login")
def login(dados: Credenciais, request: Request, response: Response, db: Session = Depends(get_db)):
    conta = autenticar(db, dados.usuario, dados.senha)
    if conta is None:
        registrar(db, request, dados.usuario, "login_falhou")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Usuário ou senha inválidos.")

    token = criar_sessao(db, conta, ip_cliente(request))
    response.set_cookie(
        key=config.COOKIE_SESSAO,
        value=token,
        max_age=config.SESSAO_MINUTOS * 60,
        httponly=True,                     # JavaScript da página não lê o cookie
        samesite="strict",                 # não é enviado em requisições de outros sites
        secure=config.MODE == "seguro",    # só trafega por HTTPS no modo seguro
    )
    registrar(db, request, conta.usuario, "login")
    return _perfil(conta)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    session_id: str | None = Cookie(default=None),
):
    if session_id:
        encerrar_sessao(db, session_id)
        registrar(db, request, None, "logout")
    response.delete_cookie(config.COOKIE_SESSAO)
    return {"status": "sessão encerrada"}


@router.get("/me")
def me(conta: Usuario = Depends(usuario_atual)):
    return _perfil(conta)
