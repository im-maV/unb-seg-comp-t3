"""PLACEHOLDER - Módulo 3: testes de autenticação, RBAC/IDOR e HMAC (pytest).

Casos previstos (rotas em app/routers/):
- login válido -> 200 | senha errada -> 401 | sem cookie em /api/me -> 401
- funcionário em GET /api/holerites (folha) -> 403
- funcionário logado na estação do RH tentando POST /api/holerites/{id} -> 403 do app (papel)
- RH logado na estação do funcionário tentando POST -> 403 do Nginx (IP)
- funcionário A lendo GET /api/holerites/{id} do funcionário B -> 404 (IDOR)
- cookie reutilizado após logout -> 401
- HMAC: holerite íntegro -> integridade_ok true; após alterar o salário direto no banco -> false
"""
