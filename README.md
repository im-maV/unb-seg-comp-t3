# Portal de Intranet de RH - Trabalho 3 (CIC0201)

Ambiente de rede virtual com Docker Compose: clientes, gateway/firewall (iptables), servidor (Nginx + FastAPI + SQLite) e `monitor_sniffer` (tcpdump + scapy). Os experimentos são orquestrados em Python pelo pacote `lab/`.

## Requisitos

- Docker Engine ou Docker Desktop, com Docker Compose v2.
- Python 3.10 ou mais novo no host. Só a biblioteca padrão é usada: scapy e cryptography rodam dentro dos containers.
- No Windows, rode os comandos **dentro do WSL**, a partir da raiz do repositório.

## Topologia e aplicação

```
cliente_func (172.20.0.10) ─┐                                   ┌─ web  (172.21.0.10) Nginx: SPA + proxy /api
                            ├─ 172.20.0.0/24 ─ gateway ─ 172.21.0.0/24 ─┤
cliente_rh   (172.20.0.20) ─┘        (monitor_sniffer)          └─ app  (172.21.0.11) FastAPI + SQLite
```

Portal de RH (`frontend/` + `app/`) com dados fictícios:

| Usuário | Senha | Papel | Estação |
|---|---|---|---|
| `ana.silva` | `AcessoPortal2026` | funcionário | `cliente_func` |
| `carla.mendes` | `GestaoRH2026` | rh | `cliente_rh` |
| `bruno.souza`, `diego.lima` | ver `app/seed.py` | funcionário | — |

| Rota | Quem pode |
|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | todos |
| `GET /api/holerite` | qualquer usuário logado, só os próprios holerites |
| `GET /api/holerites`, `GET /api/auditoria` | papel `rh` |
| `GET /api/holerites/{id}` | papel `rh` ou o dono (outros recebem 404, proteção contra IDOR) |
| `POST /api/holerites/{id}` | papel `rh` **e** a estação `172.20.0.20` |

A edição da folha tem duas camadas de controle:
- **identidade:** o app exige o papel `rh`;
- **rede:** o Nginx (`nginx/portal.inc`) só aceita métodos de escrita vindos do IP do `cliente_rh`.

Cada holerite é assinado com HMAC-SHA256 (`app/hmac_tools.py`), e cada edição fica registrada na auditoria.

## Experimentos

```bash
python3 -m lab modulo1     # HTTP: captura e mostra credenciais, cookie e salários em texto claro
python3 -m lab modulo2     # HTTPS: mesma captura cifrada, handshake TLS, validação do certificado e comparativo
python3 -m lab comparar    # só refaz o comparativo HTTP x HTTPS a partir das evidências existentes
python3 -m lab modulo3     # autenticação, autorização por papel e adulteração detectada por HMAC
python3 -m lab modulo4     # firewall: conexões permitidas x bloqueadas, antes e depois, com registros de bloqueio
```

Os módulos 1 e 2 executam os passos abaixo:
1. sobe o ambiente no modo certo;
2. recria o banco;
3. inicia o tcpdump no gateway;
4. executa o fluxo completo nos dois clientes (`clients/tests/portal_cliente.py`):
   - **funcionário:** login → consulta → tentativa de edição (403) → logout;
   - **RH:** login → consulta → folha → edição → logout;
5. disseca o pcap com scapy (`monitor_sniffer/analise/analisar_pcap.py`);
6. confere as evidências e grava os resultados.

O Módulo 3 sobe o portal em HTTPS, recria os dados fictícios e executa a matriz de
testes de acesso (`clients/tests/modulo3_auth.py`): login válido e inválido, acesso sem
sessão, cookie inventado, cookie reutilizado após o logout, folha restrita ao papel
`rh`, leitura do holerite de outro funcionário (404, proteção contra IDOR) e bloqueio
de edição por estação (Nginx, por IP) e por papel (app). Em seguida, altera um centavo
do salário diretamente no banco sem recalcular o HMAC e confirma que a API reporta
integridade inválida. Ao final, recria os dados para deixar os holerites íntegros.

O HMAC protege os **dados armazenados**: detecta alteração feita fora da aplicação.
A chave fica só no servidor, então o cliente não consegue refazer a conta, e a
integridade em trânsito fica a cargo do TLS (Módulo 2).

### Evidências geradas

| Arquivo | Conteúdo |
|---|---|
| `captures/modulo1_http.pcap`, `captures/modulo2_https.pcap` | capturas para abrir no Wireshark |
| `evidencias/logs/moduloN_relatorio.md` | relatório legível de cada módulo |
| `evidencias/logs/moduloN_resumo.json` | resultado, SHA-256 do pcap e todas as verificações |
| `evidencias/logs/moduloN_analise.json` | dissecação completa do pcap (HTTP ou TLS) |
| `evidencias/logs/moduloN_clientes.json` | cada requisição dos clientes, com status esperado e recebido |
| `evidencias/logs/modulo2_certificado.json` | certificado, cadeia e testes de validação (CA ausente, nome errado) |
| `evidencias/logs/modulo2_chaves_tls.log` | chaves de sessão TLS (SSLKEYLOGFILE) |
| `evidencias/logs/comparativo_http_https.md` | tabela comparativa para o relatório |
| `evidencias/logs/modulo3_relatorio.md` | resultados de autenticação e detecção de adulteração por HMAC |
| `evidencias/logs/modulo3_testes.json`, `evidencias/logs/modulo3_resumo.json` | registros estruturados dos testes do Módulo 3 |
| `captures/modulo4_{antes,depois}_{clientes,servidores}.pcap` | capturas do Módulo 4 nos dois lados do gateway |
| `evidencias/logs/modulo4_tabela_regras.md` | política de segurança e tabela de regras aplicadas, com contadores |
| `evidencias/logs/modulo4_bloqueios.log` | registros de bloqueio do firewall (ulogd2) |
| `evidencias/logs/modulo4_iptables.txt` | saída bruta de `iptables-save -c` e `iptables -L -v -n` |
| `evidencias/logs/modulo4_nmap.txt` | varreduras nmap antes e depois |
| `evidencias/logs/modulo4_testes.json` | cada teste de conexão, antes e depois, com captura e registro |
| `evidencias/logs/modulo4_relatorio.md` | relatório do Módulo 4 |

**Decifrar o HTTPS no Wireshark:** em *Preferências → Protocols → TLS → (Pre)-Master-Secret log filename*, aponte para `evidencias/logs/modulo2_chaves_tls.log`. Isso mostra que o conteúdo só fica ilegível para quem não tem as chaves.

## Módulo 4: firewall, controle de acesso e monitoramento

O firewall roda no `gateway` com iptables (`gateway/firewall_seguro.sh`). A política padrão é DROP, e só passam as conexões de que o portal precisa:

| Política | Regras |
|---|---|
| Portal só por HTTPS; a porta 80 só redireciona para HTTPS | R04, R05 |
| Porta administrativa 8443 só da estação do RH; as outras recebem REJECT | R06, R07 |
| Nenhuma estação acessa o backend (`app:8000`) direto; só o Nginx | R08 |
| Ping de diagnóstico ao servidor web, com limite de taxa | R09 |
| Servidores não iniciam conexões com as estações | R10 |
| Anti-spoofing, firewall com estado, gateway sem serviços expostos | R01 a R03, R12 a R15 |
| Todo o resto é descartado e registrado | R11, R15 |

Cada regra tem um comentário `Rnn: descrição`. O `python3 -m lab modulo4` monta a tabela de regras a partir do que está aplicado no kernel (`iptables-save -c`), com o contador de pacotes de cada regra.

**Registros de bloqueio:** as regras de bloqueio mandam o pacote ao NFLOG antes de descartá-lo, e o `ulogd2` grava cada um em `/var/log/firewall/bloqueios.log` no gateway, no formato do alvo LOG (`FW-BLOQ-ADMIN: IN=... SRC=... DST=... DPT=8443 ...`). O alvo LOG não serve aqui: o kernel o ignora fora do namespace de rede inicial, ou seja, dentro de containers.

O `python3 -m lab modulo4` executa os passos abaixo:
1. sobe o ambiente com o firewall **aberto** e roda a matriz de testes (`clients/tests/modulo4_testes.json`), capturando nas duas interfaces do gateway;
2. faz uma varredura nmap a partir de cada estação;
3. sobe de novo com o firewall **seguro**, confere que o fluxo do portal continua funcionando e repete os testes, as capturas e a varredura;
4. coleta regras, contadores e registros de bloqueio, disseca os pcaps e confere cada teste.

Ao final, o ambiente fica com o firewall seguro ativo. Comandos úteis para acompanhar ao vivo (funcionam também no `cmd` do Windows):
```bash
docker exec gateway tail -f /var/log/firewall/bloqueios.log                 # bloqueios em tempo real
docker exec gateway iptables -L FORWARD -v -n --line-numbers                # regras e contadores
docker exec gateway sh /fw/firewall_aberto.sh                               # desliga o firewall (antes)
docker exec gateway sh /fw/firewall_seguro.sh                               # liga o firewall (depois)
docker exec cliente_func python /tests/modulo4_firewall.py --perfil cliente_func --cacert /certs/ca.crt
docker exec gateway ip -br -4 addr                                          # qual ethN é de qual rede
```

O `app` ganhou uma rota de volta para a rede de clientes via gateway, como o `web`. Sem ela, o SYN de uma estação já chegava ao backend e só a resposta se perdia. Com a rota, quem isola o backend é o firewall (regra R08), e o teste "antes" mostra o backend acessível sem ele.

## Configuração (.env)

Os comandos do `lab` criam o `.env` a partir do `.env.example` na primeira execução e trocam cada `troque-me` por um segredo aleatório. Para gerar um segredo à mão:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```
A `HMAC_KEY` assina os holerites. Depois de trocá-la, rode `python3 -m lab reset-db`; caso contrário, os holerites assinados com a chave antiga aparecem como "HMAC inválido".

## Certificados (Módulo 2)

O `python3 -m lab modulo2` gera os certificados sozinho se `certs/` estiver vazio. Para gerar um par novo (CA + certificado do servidor), por exemplo quando expirarem ou para mostrar a geração na apresentação:
```bash
python3 -m lab certs --forcar
docker compose restart web      # o Nginx só lê o certificado ao iniciar
```
Esse comando substitui `ca.crt`, `ca.key`, `server.crt` e `server.key`. Os arquivos são gerados dentro de um container (`clients/tools/gen_certs.py`) e ficam com dono root no WSL; por isso, use `--forcar` em vez de apagá-los à mão. Como a CA também muda, reinicie os navegadores (`docker compose --profile navegador restart`) para que eles instalem a nova CA.

Para inspecionar o certificado gerado:
```bash
openssl x509 -in certs/server.crt -noout -subject -issuer -dates -ext subjectAltName
```

## Navegador (Firefox via noVNC)

Dois Firefox opcionais, acessados pelo navegador do host. Cada um compartilha a rede de um cliente: mesmo IP, mesmas rotas pelo gateway e mesmo `/etc/hosts`. Assim o tráfego deles passa pelo firewall e pelo sniffer como o de qualquer estação.

| Endereço no host | Container | Estação (IP) | Pode editar a folha? |
|---|---|---|---|
| http://localhost:5800 | `navegador_rh` | `cliente_rh` (172.20.0.20) | sim, com o usuário `carla.mendes` |
| http://localhost:5801 | `navegador_func` | `cliente_func` (172.20.0.10) | não: o Nginx bloqueia por IP, mesmo com usuário RH |

```bash
python3 -m lab up --modo seguro --nginx https                # ou: python3 -m lab modulo2
docker compose --profile navegador up -d navegador_rh       # e/ou navegador_func
docker compose --profile navegador stop navegador_rh navegador_func
```

- A porta 5800 é a interface web (noVNC) da imagem `jlesage/firefox`. As portas ficam ligadas só a `127.0.0.1`.
- A CA do laboratório é instalada no Firefox por política (`navegador/policies.json`), então o HTTPS abre sem aviso. A página inicial é `http://rh.empresa.local/`, que no modo HTTPS redireciona para `https://`.
- Se um módulo recriar o `cliente_rh` ou o `cliente_func`, o navegador perde a rede. Basta subi-lo de novo com o comando acima.
- **HSTS:** depois de abrir o portal em HTTPS, o Firefox passa a exigir HTTPS para `rh.empresa.local` (o próprio mecanismo de segurança funcionando). Para voltar a ver o modo HTTP no navegador, recrie o container: `docker compose --profile navegador up -d --force-recreate navegador_rh`.
- Para capturar o tráfego do navegador, rode `python3 -m lab captura demo_navegador "tcp port 80 or tcp port 443"` enquanto usa o portal.
- Com redes `internal: true` (Linux nativo), o Docker não publica portas. Nesse caso o noVNC não fica acessível do host.

## Outros comandos

```bash
python3 -m lab up --modo seguro --nginx https   # sobe o ambiente para exploração manual
python3 -m lab certs [--forcar]                 # gera a CA e o certificado do servidor em certs/
python3 -m lab reset-db                         # recria o banco com os dados fictícios
python3 -m lab captura teste "tcp port 443"     # captura manual até Ctrl+C -> captures/teste.pcap
python3 -m lab analisar teste.pcap              # disseca qualquer pcap de captures/
python3 -m lab down                             # derruba os containers
```

Fora as portas do noVNC (5800 e 5801, só em `127.0.0.1`), nada é publicado no host: todo acesso parte de um cliente. Exemplo de teste manual a partir de um cliente:
```bash
docker compose exec cliente_rh curl --cacert /certs/ca.crt https://rh.empresa.local/api/health
```

### Diferenças entre WSL/Docker Desktop e Linux nativo

As redes só ficam isoladas (`internal: true`) no Linux nativo. No Docker Desktop as redes `internal` quebram o roteamento pelo gateway, então elas ficam abertas. Essa limitação deve ser citada no relatório. O `lab` detecta o caso sozinho; para forçar, use `DOCKER_INTERNAL_NETWORKS=true python3 -m lab modulo1`.

Os arquivos criados pelos containers (como `certs/*.key`) pertencem ao root no WSL. Para gerá-los de novo, use `python3 -m lab certs --forcar` em vez de apagá-los à mão.

## Estrutura

- `lab/`: orquestrador dos experimentos (CLI `python3 -m lab`).
- `app/`: API FastAPI (sessões, papéis, holerites com HMAC, auditoria).
- `frontend/`: SPA (HTML + JavaScript puro) servida pelo Nginx.
- `nginx/`: modos `http.conf` e `https.conf`, com rotas comuns em `portal.inc`.
- `clients/tests/`: scripts executados nos clientes (`portal_cliente.py`, `tls_info.py`, `modulo3_auth.py`, `modulo4_firewall.py`, `dados_demo.json`, `modulo4_testes.json`).
- `clients/tools/gen_certs.py`: geração da CA e do certificado (biblioteca cryptography).
- `monitor_sniffer/analise/`: dissecadores de pcap (scapy): `analisar_pcap.py` (HTTP/TLS) e `analisar_firewall.py` (tentativas de conexão).
- `navegador/policies.json`: política do Firefox (instala a CA do laboratório e define a página inicial).
- `gateway/`: gateway, regras de firewall (`firewall_aberto.sh`, `firewall_seguro.sh`) e registro de bloqueios (`ulogd.conf`).
- `certs/`, `captures/`, `evidencias/`: arquivos gerados.
