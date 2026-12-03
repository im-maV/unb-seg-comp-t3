"""Módulo 3 - testes de autenticação, autorização e integridade HMAC."""

from __future__ import annotations

from decimal import Decimal

from . import ambiente as amb
from .saida import FalhaLab, Passos, verificacao

BASE = f"https://{amb.HOST}"
CA = "/certs/ca.crt"
ARQ = {
    "testes": amb.LOGS / "modulo3_testes.json",
    "resumo": amb.LOGS / "modulo3_resumo.json",
    "relatorio": amb.LOGS / "modulo3_relatorio.md",
}


def _executar_cliente(
    fase: str,
    holerite_id: int | None = None,
    estacao: str = "cliente_func",
    extra: tuple[str, ...] = (),
    tolerar_falha: bool = False,
) -> dict:
    """Roda o script de testes em uma estação (container).

    Com tolerar_falha, um código de saída 1 não interrompe o módulo quando o script
    devolveu a lista de testes: assim o relatório registra os casos que FALHARAM em
    vez de o módulo abortar sem evidência.
    """
    comando = [
        "python",
        "/tests/modulo3_auth.py",
        "--fase",
        fase,
        "--base",
        BASE,
        "--cacert",
        CA,
    ]
    if holerite_id is not None:
        comando += ["--holerite-id", str(holerite_id)]
    comando += list(extra)
    dados, codigo = amb.executar_json(estacao, *comando)
    tem_resultados = isinstance(dados, dict) and "testes" in dados
    if codigo != 0 and not (tolerar_falha and tem_resultados):
        raise FalhaLab(f"Teste do Módulo 3 ({fase}, {estacao}) falhou: {dados}")
    return dados


def _resumir(item: str, parte: dict) -> None:
    """Mostra no terminal o saldo de um conjunto de testes (os detalhes ficam no relatório)."""
    total = len(parte["testes"])
    passou = sum(1 for t in parte["testes"] if t["ok"])
    verificacao(
        {
            "item": item,
            "ok": parte["sucesso"],
            "detalhe": f"{passou}/{total} verificações OK",
        }
    )


def _juntar(*partes: dict) -> dict:
    """Une várias execuções do cliente em um único conjunto de testes de acesso."""
    return {
        "testes": [t for parte in partes for t in parte["testes"]],
        "sucesso": all(parte["sucesso"] for parte in partes),
    }


def _adulterar_salario(holerite_id: int) -> dict:
    codigo = """
import json
import sys
from database import SessionLocal
from models import Holerite

with SessionLocal() as db:
    holerite = db.get(Holerite, int(sys.argv[1]))
    if holerite is None:
        raise SystemExit("Holerite não encontrado")
    antes = holerite.salario_bruto_centavos
    holerite.salario_bruto_centavos += 1
    db.commit()
    print(json.dumps({"antes_centavos": antes, "depois_centavos": holerite.salario_bruto_centavos}))
"""
    alteracao, codigo_saida = amb.executar_json(
        "app", "python", "-c", codigo, str(holerite_id)
    )
    if codigo_saida != 0:
        raise FalhaLab(f"Não foi possível alterar o campo protegido: {alteracao}")
    return alteracao


def _verificar_integridade(antes: dict, depois: dict, alteracao: dict) -> dict:
    salario_antes = int(Decimal(str(antes["holerite"]["salario_bruto"])) * 100)
    salario_depois = int(Decimal(str(depois["holerite"]["salario_bruto"])) * 100)
    return {
        "campo_alterado": "salario_bruto",
        "centavos_antes": alteracao["antes_centavos"],
        "centavos_depois": alteracao["depois_centavos"],
        "salario_antes": antes["holerite"]["salario_bruto"],
        "salario_depois": depois["holerite"]["salario_bruto"],
        "integridade_antes": antes["holerite"]["integridade_ok"],
        "integridade_depois": depois["holerite"]["integridade_ok"],
        "hmac_inalterado": antes["holerite"]["hmac"] == depois["holerite"]["hmac"],
        "sucesso": (
            antes["sucesso"]
            and depois["holerite"]["integridade_ok"] is False
            and alteracao["depois_centavos"] == alteracao["antes_centavos"] + 1
            and salario_antes == alteracao["antes_centavos"]
            and salario_depois == alteracao["depois_centavos"]
            and antes["holerite"]["hmac"] == depois["holerite"]["hmac"]
        ),
    }


def _relatorio(
    resumo: dict, acessos: dict, integridade: dict, antes: dict, depois: dict
) -> str:
    linhas = [
        "# Módulo 3 - Autenticação e integridade",
        "",
        f"Gerado em {resumo['gerado_em']}. Resultado: **{resumo['resultado']}**.",
        "",
        "## Testes de autenticação e autorização",
        "",
        "| Caso | Requisição | Esperado | Recebido | Resultado |",
        "|---|---|---:|---:|---|",
    ]
    for teste in acessos["testes"]:
        origem = f" (negado pelo {teste['origem']})" if teste.get("origem") else ""
        recebido = teste["status"] if teste["status"] is not None else "-"
        linhas.append(
            f"| {teste.get('caso', '')} | `{teste['metodo']} {teste['caminho']}` | "
            f"{teste['esperado']} | {recebido} | {'OK' if teste['ok'] else 'FALHOU'}{origem} |"
        )
    linhas += [
        "",
        "## Verificação HMAC antes e depois da adulteração",
        "",
        f"- Holerite testado: `{antes['holerite']['id']}`.",
        f"- Antes: salário bruto `{antes['holerite']['salario_bruto']:.2f}`, "  # noqa: ISC004
        f"integridade `{str(antes['holerite']['integridade_ok']).lower()}`.",
        f"- Alteração direta no banco: `salario_bruto` +1 centavo "  # noqa: ISC004
        f"({integridade['centavos_antes']} → {integridade['centavos_depois']}); "
        "o HMAC não foi recalculado.",
        f"- Depois: salário bruto `{depois['holerite']['salario_bruto']:.2f}`, "  # noqa: ISC004
        f"integridade `{str(depois['holerite']['integridade_ok']).lower()}`.",
        f"- Assinatura permaneceu igual após a alteração: "  # noqa: ISC004
        f"`{str(integridade['hmac_inalterado']).lower()}`.",
        "",
        "## Resultado",
        "",
        f"- Testes de acesso: **{'OK' if acessos['sucesso'] else 'FALHOU'}**.",
        f"- Detecção da alteração pelo HMAC: **{'OK' if integridade['sucesso'] else 'FALHOU'}**.",
        "",
    ]
    return "\n".join(linhas)


def executar() -> dict:
    passo = Passos(9)
    passo("Preparando o ambiente e os certificados")
    isoladas = amb.preparar()
    amb.garantir_certificados()

    passo("Subindo o portal em HTTPS e recriando os dados fictícios")
    amb.subir("seguro", "aberto", "https")
    amb.aguardar_portal(BASE, CA)
    amb.resetar_banco()

    try:
        passo("Testando senha inválida, ausência de sessão e papéis")
        acessos = _executar_cliente("acessos", tolerar_falha=True)
        _resumir("matriz de acesso (autenticação, papéis, IDOR, sessão)", acessos)

        passo("Confirmando a integridade inicial do holerite")
        antes = _executar_cliente("antes")
        holerite_id = antes["holerite"]["id"]

        passo("Testando o bloqueio de edição por estação (Nginx) e por papel (app)")
        # RH saindo da estação do funcionário: o Nginx nega pelo IP de origem.
        edicao_nginx = _executar_cliente(
            "edicao",
            holerite_id,
            estacao="cliente_func",
            tolerar_falha=True,
            extra=("--perfil", "cliente_rh", "--origem-esperada", "nginx"),
        )
        # Funcionário saindo da estação do RH: o Nginx deixa passar, o app nega pelo papel.
        edicao_app = _executar_cliente(
            "edicao",
            holerite_id,
            estacao="cliente_rh",
            tolerar_falha=True,
            extra=("--perfil", "cliente_func", "--origem-esperada", "app"),
        )
        _resumir("edição bloqueada por IP (Nginx)", edicao_nginx)
        _resumir("edição bloqueada por papel (app)", edicao_app)
        acessos = _juntar(acessos, edicao_nginx, edicao_app)

        passo("Alterando um centavo no banco sem recalcular o HMAC")
        alteracao = _adulterar_salario(holerite_id)

        passo("Verificando a detecção da adulteração pela API")
        depois = _executar_cliente("depois", holerite_id)
        integridade = _verificar_integridade(antes, depois, alteracao)
        verificacao(
            {
                "item": "alteração do salário detectada; HMAC permaneceu inalterado",
                "ok": integridade["sucesso"],
                "detalhe": (
                    f"integridade antes={integridade['integridade_antes']}, "
                    f"depois={integridade['integridade_depois']}"
                ),
            }
        )

        passo("Salvando os registros de teste")
        testes = {
            "acessos": acessos,
            "hmac_antes": antes,
            "adulteracao": alteracao,
            "hmac_depois": depois,
            "integridade": integridade,
        }
        resumo = {
            "modulo": 3,
            "titulo": "Autenticação e integridade",
            "gerado_em": amb.agora(),
            "resultado": "sucesso"
            if acessos["sucesso"] and integridade["sucesso"]
            else "falha",
            "redes_isoladas": isoladas,
            "verificacoes": {
                "testes_acesso": acessos["sucesso"],
                "deteccao_adulteracao_hmac": integridade["sucesso"],
            },
            "arquivos": [amb.relativo(p) for p in ARQ.values()],
        }
        amb.salvar_json(ARQ["testes"], testes)
        amb.salvar_json(ARQ["resumo"], resumo)
        amb.salvar_texto(
            ARQ["relatorio"], _relatorio(resumo, acessos, integridade, antes, depois)
        )
    finally:
        passo("Restaurando o banco inicial com holerites íntegros")
        amb.resetar_banco()

    if resumo["resultado"] != "sucesso":
        raise FalhaLab(
            f"Alguma verificação do Módulo 3 falhou. Veja {amb.relativo(ARQ['relatorio'])}."
        )
    print("\nMódulo 3 concluído com sucesso.")
    print(f"  Relatório: {amb.relativo(ARQ['relatorio'])}")
    return resumo
