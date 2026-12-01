"""API do Portal de RH. O Nginx entrega a SPA (frontend/) e repassa /api/* para cá."""
from fastapi import FastAPI

import config
from routers import admin, auth, holerite

documentacao = config.MODE != "seguro"

app = FastAPI(
    title="Portal RH",
    docs_url="/api/docs" if documentacao else None,
    openapi_url="/api/openapi.json" if documentacao else None,
    redoc_url=None,
)

app.include_router(auth.router)
app.include_router(holerite.router)
app.include_router(admin.router)


@app.get("/api/health")
def health():
    return {"status": "ok", "modo": config.MODE}
