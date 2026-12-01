"use strict";
// SPA do Portal RH. Esconder botões aqui é só conveniência: quem decide o que
// cada usuário pode fazer é o backend (papel) e o Nginx (IP da estação).
// Dados vindos da API são inseridos com textContent (nunca innerHTML) para evitar XSS.

const $ = (id) => document.getElementById(id);
const moeda = new Intl.NumberFormat("pt-BR", { style: "currency", currency: "BRL" });
const TELAS = ["tela-carregando", "tela-login", "tela-painel"];

async function api(metodo, caminho, corpo) {
  const opcoes = { method: metodo, credentials: "same-origin", headers: {} };
  if (corpo !== undefined) {
    opcoes.headers["Content-Type"] = "application/json";
    opcoes.body = JSON.stringify(corpo);
  }
  const resposta = await fetch(caminho, opcoes);
  const tipo = resposta.headers.get("Content-Type") || "";
  const dados = tipo.includes("application/json") ? await resposta.json() : null;
  return { status: resposta.status, ok: resposta.ok, dados };
}

function explicarErro(r) {
  const detalhe = r.dados && r.dados.detail;
  if (typeof detalhe === "string") return detalhe;
  if (Array.isArray(detalhe)) return detalhe.map((d) => d.msg).join("; ");
  if (r.status === 403) return "Bloqueado pelo servidor web: esta estação não pode alterar a folha salarial.";
  return `Erro inesperado (HTTP ${r.status}).`;
}

function mostrar(tela) {
  for (const id of TELAS) $(id).hidden = id !== tela;
}

function celula(texto, classe) {
  const td = document.createElement("td");
  td.textContent = texto;
  if (classe) td.className = classe;
  return td;
}

function celulaIntegridade(ok) {
  const td = document.createElement("td");
  const selo = document.createElement("span");
  selo.className = "selo " + (ok ? "ok" : "falha");
  selo.textContent = ok ? "HMAC válido" : "HMAC inválido";
  td.append(selo);
  return td;
}

function linhaVazia(colunas, texto) {
  const tr = document.createElement("tr");
  const td = celula(texto, "sutil");
  td.colSpan = colunas;
  tr.append(td);
  return tr;
}

async function carregarMeus() {
  const r = await api("GET", "/api/holerite");
  const corpo = $("corpo-meus");
  corpo.replaceChildren();
  if (!r.ok) { corpo.append(linhaVazia(5, explicarErro(r))); return; }
  if (r.dados.length === 0) { corpo.append(linhaVazia(5, "Nenhum holerite.")); return; }
  for (const h of r.dados) {
    const tr = document.createElement("tr");
    tr.append(
      celula(h.competencia),
      celula(moeda.format(h.salario_bruto), "num"),
      celula(moeda.format(h.descontos), "num"),
      celula(moeda.format(h.salario_liquido), "num forte"),
      celulaIntegridade(h.integridade_ok),
    );
    corpo.append(tr);
  }
}

function campoValor(valor, rotulo) {
  const input = document.createElement("input");
  input.type = "number";
  input.min = "0";
  input.step = "0.01";
  input.value = valor.toFixed(2);
  input.setAttribute("aria-label", rotulo);
  return input;
}

async function carregarFolha() {
  const r = await api("GET", "/api/holerites");
  const corpo = $("corpo-folha");
  corpo.replaceChildren();
  if (!r.ok) { corpo.append(linhaVazia(7, explicarErro(r))); return; }
  for (const h of r.dados) {
    const tr = document.createElement("tr");
    const bruto = campoValor(h.salario_bruto, `Salário bruto de ${h.nome}`);
    const descontos = campoValor(h.descontos, `Descontos de ${h.nome}`);
    const liquido = celula(moeda.format(h.salario_liquido), "num forte");
    const atualizar = () => liquido.textContent = moeda.format((Number(bruto.value) || 0) - (Number(descontos.value) || 0));
    bruto.addEventListener("input", atualizar);
    descontos.addEventListener("input", atualizar);

    const nome = document.createElement("td");
    const sub = document.createElement("div");
    sub.className = "sutil";
    sub.textContent = h.cargo;
    nome.append(h.nome, sub);

    const tdBruto = document.createElement("td");
    tdBruto.className = "num";
    tdBruto.append(bruto);
    const tdDesc = document.createElement("td");
    tdDesc.className = "num";
    tdDesc.append(descontos);

    const salvar = document.createElement("button");
    salvar.type = "button";
    salvar.textContent = "Salvar";
    salvar.addEventListener("click", () => salvarHolerite(h, bruto.value, descontos.value, salvar));
    const tdAcao = document.createElement("td");
    tdAcao.append(salvar);

    tr.append(nome, celula(h.competencia), tdBruto, tdDesc, liquido, celulaIntegridade(h.integridade_ok), tdAcao);
    corpo.append(tr);
  }
}

async function salvarHolerite(h, bruto, descontos, botao) {
  const msg = $("folha-msg");
  botao.disabled = true;
  const r = await api("POST", `/api/holerites/${h.id}`, {
    salario_bruto: Number(bruto),
    descontos: Number(descontos),
  });
  botao.disabled = false;
  msg.className = "mensagem " + (r.ok ? "sucesso" : "erro");
  msg.textContent = r.ok
    ? `Holerite de ${h.nome} (${h.competencia}) atualizado e reassinado.`
    : explicarErro(r);
  if (r.ok) await Promise.all([carregarFolha(), carregarMeus(), carregarAuditoria()]);
}

async function carregarAuditoria() {
  const r = await api("GET", "/api/auditoria?limite=15");
  const lista = $("lista-auditoria");
  lista.replaceChildren();
  if (!r.ok) return;
  for (const a of r.dados) {
    const li = document.createElement("li");
    const quando = document.createElement("span");
    quando.className = "sutil";
    quando.textContent = new Date(a.quando).toLocaleString("pt-BR");
    li.append(quando, ` ${a.usuario || "—"} @ ${a.ip}: ${a.acao}${a.detalhe ? " · " + a.detalhe : ""}`);
    lista.append(li);
  }
}

async function abrirPainel(usuario) {
  $("sessao-nome").textContent = usuario.nome;
  $("sessao-papel").textContent = usuario.papel === "rh" ? "RH" : "Funcionário";
  $("sessao").hidden = false;
  const ehRh = usuario.papel === "rh";
  $("bloco-folha").hidden = !ehRh;
  $("bloco-auditoria").hidden = !ehRh;
  $("folha-msg").textContent = "";
  mostrar("tela-painel");
  await Promise.all([carregarMeus(), ehRh ? carregarFolha() : null, ehRh ? carregarAuditoria() : null]);
}

function abrirLogin() {
  $("sessao").hidden = true;
  $("form-login").reset();
  mostrar("tela-login");
}

$("form-login").addEventListener("submit", async (evento) => {
  evento.preventDefault();
  const form = new FormData(evento.target);
  $("login-erro").textContent = "";
  const r = await api("POST", "/api/login", { usuario: form.get("usuario"), senha: form.get("senha") });
  if (r.ok) await abrirPainel(r.dados);
  else $("login-erro").textContent = explicarErro(r);
});

$("sair").addEventListener("click", async () => {
  await api("POST", "/api/logout");
  abrirLogin();
});

(async () => {
  const r = await api("GET", "/api/me");
  if (r.ok) await abrirPainel(r.dados);
  else abrirLogin();
})();
