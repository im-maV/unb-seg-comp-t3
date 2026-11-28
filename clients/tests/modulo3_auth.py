"""PLACEHOLDER - Módulo 3: testes de autenticação, RBAC/IDOR e HMAC.

Casos previstos:
- login válido -> 200 | senha errada -> 401
- funcionário acessando /admin -> 403
- funcionário A lendo holerite do funcionário B -> 403
- sem login -> redirect
- HMAC: mensagem original válida; após alterar o salário, inválida
"""
