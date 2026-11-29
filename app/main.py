import os

from fastapi import FastAPI, Form

MODO = os.getenv("MODO", "inseguro")

app = FastAPI(title="Portal RH", docs_url=None if MODO == "seguro" else "/docs")


@app.get("/")
def hello():
    return {"status": 200, "message": "Hello World"}


@app.get("/health")
def health():
    return {"status": "ok", "modo": MODO}


if MODO == "inseguro":

    @app.post("/demo/login")
    def demo_login(usuario: str = Form(...), senha: str = Form(...)):
        return {
            "demo": True,
            "message": "Requisicao recebida sem autenticacao; use somente no laboratorio.",
            "usuario_recebido": usuario,
            "senha_recebida": bool(senha),
        }
