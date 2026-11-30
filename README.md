# Portal de Intranet de RH - Trabalho 3 (CIC0201)

Ambiente de rede virtual com Docker Compose: clientes, gateway/firewall (iptables), servidor (Nginx + FastAPI + SQLite) e `monitor_sniffer` (tcpdump).

## Requisitos

Docker Engine ou Docker Desktop e Docker Compose v2. Execute todos os comandos a partir da raiz do repositório.

## Subir o ambiente
```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
```

Os scripts de módulo (`scripts/modulo*.sh`) já fazem isso sozinhos: criam o `.env` se ele não existir e sobem os serviços no modo necessário. Este passo manual só é preciso para explorar o ambiente fora dos módulos.

### Diferenças entre rodar no WSL/Docker Desktop e no Linux nativo

As redes só ficam isoladas (`internal: true`) no Linux nativo. No Docker Desktop (incluindo o WSL com Docker Desktop) as redes `internal` quebram o roteamento pelo gateway, então elas ficam abertas e o isolamento total não existe; isso é uma limitação do ambiente e deve ser citada no relatório.

Os scripts detectam o caso sozinhos pela variável `DOCKER_INTERNAL_NETWORKS`. Para forçar um valor:
```bash
DOCKER_INTERNAL_NETWORKS=true sh scripts/modulo1.sh
```
Ao subir o ambiente manualmente com `docker compose`, defina a mesma variável no comando ou no `.env`.

## Acessar os containers
```bash
docker compose exec cliente_func sh
docker compose exec cliente_rh sh
docker compose exec gateway sh
```
Não há portas publicadas no host: todo teste parte de um cliente.

## Teste de comunicação
Para verificar se as sub-redes estão funcionando, teste a comunicação entre `cliente_func` e `app` (através do Nginx):
```bash
docker compose exec cliente_func curl -v http://rh.empresa.local
```

## Alternar modos
```bash
FW_MODE=seguro NGINX_MODE=https docker compose up -d --force-recreate gateway web
# ou, sem recriar o gateway:
docker compose exec gateway sh /fw/firewall_seguro.sh
```

## Módulo 1 — HTTP sem criptografia

```bash
sh scripts/modulo1.sh
```

O script sobe o ambiente em modo inseguro (HTTP, firewall aberto), captura o tráfego durante o login e o acesso à área protegida, e confere que as informações abaixo aparecem em texto claro na captura:

- credenciais enviadas no login;
- cabeçalhos da requisição e da resposta (`Host`, `Content-Type`, `Server`);
- cookie de sessão entregue no login e reenviado na requisição seguinte.

Use somente as credenciais fictícias do laboratório (definidas em `tests/dados_demo.sh`). Elas trafegam sem criptografia por design.

### Evidências geradas

| Arquivo | Conteúdo |
|---|---|
| `captures/modulo1_http.pcap` | Captura completa (do SYN ao FIN), para abrir no Wireshark |
| `evidencias/logs/modulo1_execucao.log` | Resultado, SHA-256 do pcap e verificações realizadas |
| `evidencias/logs/modulo1_pacotes.txt` | Pacotes com dados, em texto (`tcpdump -A`) |
| `evidencias/logs/modulo1_cliente.log` | Resposta do servidor vista pelo cliente |
| `evidencias/logs/modulo1_rotas.txt` | Estado dos containers e rotas |

Para consultar a captura com os containers ativos:
```bash
docker compose exec monitor_sniffer tcpdump -nn -A -r /captures/modulo1_http.pcap
```

## Capturas manuais (arquivos em ./captures, abrir no Wireshark)

Para testes avulsos e depuração; os scripts de módulo têm captura própria.
```bash
sh scripts/capture.sh teste_http "tcp port 80"     # Ctrl+C para parar
```
Use nomes que não colidam com as evidências dos módulos (`modulo1_http` etc.), senão a captura manual sobrescreve o pcap do módulo.

## Derrubar / resetar
```bash
docker compose down            # mantém data/ e captures/
docker compose down -v --remove-orphans
```

## Estrutura

- `app/`: aplicação FastAPI.
- `clients/`: clientes e testes do laboratório.
- `gateway/`: gateway e regras de firewall (iptables).
- `nginx/`: configuração do servidor web (modos http/https).
- `monitor_sniffer/`: ferramenta de captura de tráfego (tcpdump).
- `scripts/`: scripts dos experimentos.
  - `modulo1.sh`: experimento do Módulo 1.
  - `funcoes_modulo.sh`: funções comuns aos módulos (captura, validação, evidências).
  - `capture.sh`: captura manual.
- `tests/`: dados e scripts de teste executados dentro do cliente.
- `certs/`: certificados de laboratório.
- `captures/`: capturas PCAP.
- `evidencias/`: logs e imagens.
