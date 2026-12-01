"""Configuração do app lida das variáveis de ambiente (definidas no .env e no docker-compose.yml)."""
import os
import sys

# inseguro: cookie de sessão sem a flag Secure e documentação da API exposta (Módulo 1).
# seguro:   cookie com Secure e documentação desligada (Módulo 2 em diante).
MODE = os.getenv("MODE", "inseguro").strip().lower()
if MODE not in {"inseguro", "seguro"}:
    sys.exit(f"MODE inválido: {MODE!r} (use inseguro ou seguro)")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:////data/rh.db")

COOKIE_SESSAO = "session_id"
SESSAO_MINUTOS = int(os.getenv("SESSAO_MINUTOS", "30"))

HMAC_KEY = os.getenv("HMAC_KEY", "").strip()
if HMAC_KEY in {"", "troque-me"}:
    print(
        "[config] AVISO: HMAC_KEY ausente ou com valor padrão; "
        "gere uma chave aleatória no .env (python3 -c 'import secrets; print(secrets.token_hex(32))').",
        file=sys.stderr,
    )
    HMAC_KEY = HMAC_KEY or "chave-de-laboratorio-insegura"
