import os

from fastapi import Cookie, FastAPI, Form, HTTPException, Response

# Define o modo da aplicação e o identificador fixo da sessão.
MODE = os.getenv("MODE", "inseguro")
SESSION_ID = "7f3a9c2d8e1b4a6f5c0d7e2a9b4f1c63"

app = FastAPI(title="Portal RH", docs_url=None if MODE == "seguro" else "/docs")


@app.get("/")
def hello():
    return {"status": 200, "message": "Hello World"}


# Informa o estado da API e o modo em que ela está executando.
@app.get("/health")
def health():
    return {"status": "ok", "modo": MODE}


# No modo inseguro, aceita qualquer usuário e senha sem validar as credenciais.
if MODE == "inseguro":
    # Recebe o formulário de login e cria um cookie HTTP para manter a sessão.
    @app.post("/login")
    def login(
        response: Response,
        user: str = Form(...),
        password: str = Form(...),
    ):
        response.set_cookie(
            key="session_id",
            value=SESSION_ID,
            httponly=True,
            samesite="lax",
        )
        return {"status": "success", "user": user}

    # Lê o cookie enviado pelo cliente e permite o acesso somente com a sessão válida.
    @app.get("/profile")
    def profile(session_id: str | None = Cookie(default=None)):
        if session_id != SESSION_ID:
            raise HTTPException(status_code=401, detail="Sessão inválida ou ausente.")
        return {"authenticated": True, "user": "ana.silva"}
