"""HMAC-SHA256 dos holerites e verificação com hmac.compare_digest()."""
import hashlib
import hmac

import config


def assinar(mensagem: bytes) -> str:
    return hmac.new(config.HMAC_KEY.encode(), mensagem, hashlib.sha256).hexdigest()


def verificar(mensagem: bytes, tag: str | None) -> bool:
    # compare_digest leva o mesmo tempo independentemente de onde os valores diferem.
    return hmac.compare_digest(assinar(mensagem), tag or "")


def mensagem_holerite(h) -> bytes:
    """Forma canônica dos campos protegidos de um holerite."""
    return (
        f"holerite|{h.id}|{h.usuario_id}|{h.competencia}|"
        f"{h.salario_bruto_centavos}|{h.descontos_centavos}"
    ).encode()


def assinar_holerite(h) -> None:
    h.hmac = assinar(mensagem_holerite(h))


def verificar_holerite(h) -> bool:
    return verificar(mensagem_holerite(h), h.hmac)
