# Portal de Intranet de RH - Trabalho 3 (CIC0201)

Ambiente de rede virtual com Docker Compose: clientes, gateway/firewall (iptables), servidor (Nginx + FastAPI + SQLite) e monitor_sniffer (tcpdump).

## Subir o ambiente
```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
```

### Diferenças entre rodar no WSL e Linux nativo
É preciso descomentar as linhas **internal:true** do arquivo docker-compose.yml, quando o ambiente estiver sendo executado em linux nativo


## Acessar os containers
```bash
docker compose exec cliente_func sh
docker compose exec cliente_rh sh
docker compose exec gateway sh
```
As redes são internas (sem portas publicadas no host): todo teste parte de um cliente.


## Teste de Comunicação
Para verificar se as subredes estão funcionando corretamente, testar a comunicação entre cliente_func e app (através de nginx):
```bash
docker compose exec cliente_func curl -v http://rh.empresa.local
```


## Alternar modos
```bash
FW_MODE=seguro NGINX_MODE=https docker compose up -d --force-recreate gateway web
# ou, sem recriar o gateway:
docker compose exec gateway sh /fw/firewall_seguro.sh
```

## Capturas (arquivos em ./captures, abrir no Wireshark)
### Demo do Módulo 1: HTTP sem criptografia
Execute o demo para iniciar o ambiente em modo inseguro, enviar credenciais fictícias e capturar a requisição HTTP:
```bash
sh scripts/demo_modulo1.sh
```

O script salva a captura em `captures/modulo1_http.pcap` e também exibe os pacotes no terminal com `tcpdump`; não é necessário ter o Wireshark instalado. Use somente as credenciais fictícias do laboratório; elas são transmitidas sem criptografia.

Para consultar a captura novamente, com os containers ativos, execute:
```bash
docker compose exec monitor_sniffer tcpdump -nn -A -r /captures/modulo1_http.pcap
```

### Captura manual
```bash
scripts/capture.sh modulo1_http "tcp port 80"
```

## Derrubar / resetar
Para reiniciar o ambiente se houver algum estado inconsistente (não é necessário antes de cada demo), execute os dois comandos. Para apenas derrubar o ambiente, execute só o primeiro:
```bash
docker compose down            # mantém data/ e captures/
docker compose up -d --build
```

Para remover também os volumes e containers órfãos:
```bash
docker compose down -v --remove-orphans
```

## Estrutura
Ver a árvore de pastas: `gateway/` (firewall), `nginx/` (modos http/https), `app/` (FastAPI), `clients/` (testes), `monitor_sniffer/`, `scripts/`, `certs/`, `captures/`, `evidencias/`.
