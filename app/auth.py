"""Senhas (Argon2id), sessões no servidor e dependências de autorização por papel."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

import config
from database import get_db
from models import Auditoria, Sessao, Usuario

_hasher = PasswordHasher()  # Argon2id com os parâmetros padrão da biblioteca
# Usado quando o usuário não existe, para que o tempo de resposta não revele quais usuários existem.
_HASH_FICTICIO = _hasher.hash(secrets.token_hex(16))


def agora() -> datetime:
    """Horário UTC sem fuso (o SQLite não guarda fuso horário)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_senha(senha: str) -> str:
    return _hasher.hash(senha)


def autenticar(db: Session, usuario: str, senha: str) -> Usuario | None:
    conta = db.scalar(select(Usuario).where(Usuario.usuario == usuario))
    try:
        _hasher.verify(conta.senha_hash if conta else _HASH_FICTICIO, senha)
    except (VerificationError, InvalidHashError):
        return None
    return conta


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def criar_sessao(db: Session, conta: Usuario, ip: str) -> str:
    token = secrets.token_urlsafe(32)
    momento = agora()
    db.add(Sessao(
        token_hash=_hash_token(token),
        usuario_id=conta.id,
        criada_em=momento,
        expira_em=momento + timedelta(minutes=config.SESSAO_MINUTOS),
        ip=ip,
    ))
    db.commit()
    return token


def encerrar_sessao(db: Session, token: str) -> None:
    db.execute(delete(Sessao).where(Sessao.token_hash == _hash_token(token)))
    db.commit()


def ip_cliente(request: Request) -> str:
    # X-Real-IP é preenchido pelo Nginx. O app só deve ser alcançável através dele
    # (o firewall do Módulo 4 bloqueia acesso direto à porta 8000).
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "?")


def registrar(db: Session, request: Request, usuario: str | None, acao: str, detalhe: str = "") -> None:
    db.add(Auditoria(quando=agora(), usuario=usuario, ip=ip_cliente(request), acao=acao, detalhe=detalhe[:500]))
    db.commit()


def usuario_atual(
    db: Session = Depends(get_db),
    session_id: str | None = Cookie(default=None),
) -> Usuario:
    if not session_id:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login necessário.")
    sessao = db.get(Sessao, _hash_token(session_id))
    if sessao is None or sessao.expira_em < agora():
        if sessao is not None:
            db.delete(sessao)
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sessão inválida ou expirada.")
    return sessao.usuario


def exige_papel(*papeis: str):
    """Dependência que só deixa passar usuários com um dos papéis informados."""
    def verificar(conta: Usuario = Depends(usuario_atual)) -> Usuario:
        if conta.papel not in papeis:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Acesso restrito ao papel: {', '.join(papeis)}.")
        return conta
    return verificar
