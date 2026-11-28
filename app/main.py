import os

from fastapi import FastAPI

MODO = os.getenv("MODO", "inseguro")

app = FastAPI(title="Portal RH", docs_url=None if MODO == "seguro" else "/docs")


@app.get("/")
def hello():
    return {"status": 200, "message": "Hello World"}


@app.get("/health")
def health():
    return {"status": "ok", "modo": MODO}
