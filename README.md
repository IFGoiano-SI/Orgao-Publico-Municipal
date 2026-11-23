# Trabalho Final de Segurança da Informação — Grupo 8: Órgão Público Municipal

Laboratório em Docker que reproduz a infraestrutura de uma **Prefeitura Municipal** protegida por um servidor Ubuntu Server 24.04 que faz o papel de **firewall de perímetro**. O servidor publica o **Portal da Transparência** (HTTPS), aceita administração apenas por **SSH endurecido**, usa **GPG** para trocar credenciais e audita a própria integridade com **SHA-256**. O foco do segmento é manter o serviço ao cidadão disponível e impedir o **sequestro de dados (ransomware)**.

- Instituição: Instituto Federal Goiano - Campus Ceres
- Disciplina: Segurança da Informação, 6º período, Bacharelado em Sistemas de Informação
- Professor: Roitier Campos Gonçalves
- Integrantes: Elenilton Filho Nunes da Silva, Giovana Lyssa Galdino Ribeiro e Matheus Vieira da Silva
- Relatório técnico: [docs/RELATORIO_TECNICO.pdf](docs/RELATORIO_TECNICO.pdf)

## Sumário

1. [Topologia de rede](#1-topologia-de-rede)
2. [Arquitetura do servidor](#2-arquitetura-do-servidor)
3. [Pré-requisitos](#3-pré-requisitos)
4. [Como executar](#4-como-executar)
5. [Estrutura do repositório](#5-estrutura-do-repositório)
6. [Requisito do trabalho → onde é atendido](#6-requisito-do-trabalho--onde-é-atendido)
7. [Evidências](#7-evidências)
8. [Decisões de projeto](#8-decisões-de-projeto)
9. [Diferenças entre o container e um Ubuntu Server em VM](#9-diferenças-entre-o-container-e-um-ubuntu-server-em-vm)
10. [Solução de problemas](#10-solução-de-problemas)
11. [Referências](#11-referências)

## 1. Topologia de rede

O servidor é o **único** host ligado às duas redes. O Docker isola redes diferentes entre si, então todo tráfego entre a WAN e a LAN é obrigado a atravessar a cadeia `FORWARD` do iptables do servidor, como num firewall de perímetro real.

```mermaid
flowchart LR
    subgraph WAN["WAN (internet) — 10.88.0.0/24"]
        GW["Gateway / provedor<br/>10.88.0.1"]
        A["segtrab-atacante<br/>10.88.0.20 (atacante)<br/>10.88.0.21 (cidadão, teste 08b)<br/>nmap, nping, ssh, curl"]
    end
    S["segtrab-servidor (Ubuntu 24.04)<br/>WAN eth 10.88.0.10 | LAN eth 10.88.1.10<br/>iptables: INPUT e FORWARD = DROP<br/>limite por IP de origem (hashlimit)<br/>nginx 80→443 • sshd 2222 • GPG • cron SHA-256"]
    subgraph LAN["LAN (Prefeitura) — 10.88.1.0/24"]
        I["segtrab-interno<br/>10.88.1.20<br/>estação do administrador"]
    end
    A -->|"INPUT: só 80, 443 e 2222 (limite por IP)"| S
    A -.->|"FORWARD WAN→LAN: tudo bloqueado"| S
    I -->|"FORWARD LAN→WAN: só 53, 80, 443"| S
    I -->|"SSH 2222 com chave (secadmin)"| S
    S -->|"rota padrão"| GW
```

| Host | Rede | IP estático | Rota configurada | Papel |
| --- | --- | --- | --- | --- |
| `segtrab-servidor` | WAN + LAN | `10.88.0.10` / `10.88.1.10` | padrão via `10.88.0.1` (WAN) | Firewall/roteador, Portal da Transparência, SSH |
| `segtrab-atacante` | WAN | `10.88.0.20` | `10.88.1.0/24` via `10.88.0.10` | Internet / invasor (origem dos testes de ataque) |
| `segtrab-interno` | LAN | `10.88.1.20` | padrão via `10.88.1.10` | Estação do administrador (host protegido) |

Os IPs estáticos ficam no [docker-compose.yml](docker-compose.yml) (`ipv4_address`) e as rotas estáticas nos scripts de inicialização ([scripts/](scripts/)). O endereço `10.88.0.21` não é fixo: ele é acrescentado ao atacante só durante o teste do cidadão (seção 7.2).

## 2. Arquitetura do servidor

Caminho de um pacote que chega ao servidor (cadeia `INPUT` do [scripts/firewall.sh](scripts/firewall.sh)):

```mermaid
flowchart TD
    P["Pacote chega ao servidor"] --> L{"Interface loopback?"}
    L -->|sim| OK1["ACEITA"]
    L -->|não| SC{"Flags de varredura?<br/>NULL, XMAS, SYN+FIN, SYN+RST,<br/>INVALID, conexão nova sem SYN"}
    SC -->|sim| D1["DESCARTA"]
    SC -->|não| ICMP{"É ping?"}
    ICMP -->|"sim, até 1/s"| OK3["ACEITA"]
    ICMP -->|"sim, acima do limite"| D2["DESCARTA"]
    ICMP -->|não| EST{"Conexão já estabelecida?"}
    EST -->|sim| OK2["ACEITA"]
    EST -->|não| SSH{"SSH 2222 dentro do limite do IP de origem?<br/>rajada 5, depois 3/min"}
    SSH -->|sim| OK4["ACEITA → sshd: só secadmin, só chave"]
    SSH -->|não| WEB{"80/443 dentro do limite do IP de origem?<br/>50/s, rajada 100"}
    WEB -->|sim| OK5["ACEITA → nginx: 80 redireciona para 443"]
    WEB -->|não| LOG["LOG (limitado) → política DROP"]
```

Serviços e controles dentro do servidor:

| Componente | Função | Arquivo |
| --- | --- | --- |
| iptables | Firewall de perímetro (DROP padrão, anti-scan, limite de taxa por IP de origem, FORWARD controlado) | [scripts/firewall.sh](scripts/firewall.sh) |
| OpenSSH | Administração remota: porta 2222, sem root, só `secadmin`, só chave | [config/sshd_config](config/sshd_config) |
| sudo | Elevação de privilégio do `secadmin`, com cada comando registrado em `/var/log/sudo.log` | [Dockerfile](Dockerfile) |
| nginx | Portal da Transparência: 80 redireciona para 443 (TLS 1.2/1.3, HSTS) | [config/nginx-portal.conf](config/nginx-portal.conf) |
| GnuPG | Chaves dos administradores, assinatura cruzada, troca cifrada de credenciais | [scripts/gpg_demo.sh](scripts/gpg_demo.sh) |
| sha256sum + cron | Verificação a cada minuto de 7 arquivos: `/etc/passwd`, `/etc/shadow`, regras do iptables (salvas e em vigor), página do portal, configuração do nginx e `sshd_config` | [scripts/verifica_integridade.sh](scripts/verifica_integridade.sh) |

## 3. Pré-requisitos

- Docker Desktop (Windows ou macOS) ou Docker Engine (Linux) com Docker Compose v2. Testado com Docker 28.4 e Compose 2.39.
- Cerca de 1 GB livre em disco para as imagens.
- Nenhuma porta é publicada no host e as redes usam a faixa `10.88.0.0/23`, então o laboratório não conflita com outros projetos Docker da máquina.

## 4. Como executar

Todos os comandos rodam na pasta do repositório, em PowerShell, CMD ou bash.

```bash
# 1) Constrói as imagens e sobe os 3 containers
docker compose up -d --build

# 2) Confere se os 3 estão "Up"
docker compose ps

# 3) Acompanha o servidor: inicialização, logs do SSH e a verificação de integridade a cada minuto
docker compose logs -f servidor

# 4) Entra no servidor como root, para administrar o laboratório
docker compose exec servidor bash

# 5) Desliga o laboratório (remove só os containers e as redes deste projeto)
docker compose down

# 6) Desliga e apaga também o volume da chave SSH do administrador (recomeço do zero)
docker compose down -v
```

Ao subir, o servidor executa, nesta ordem: rota padrão, ajuste de permissões, SSH, certificado TLS e nginx, firewall, linha de base de integridade, cron e, por fim, o `sshd`. A saída esperada termina com `Server listening on 0.0.0.0 port 2222.`

## 5. Estrutura do repositório

```text
.
├── docker-compose.yml          # topologia: 3 containers, 2 redes, IPs estáticos, ip_forward, NET_ADMIN
├── Dockerfile                  # 2 imagens: "servidor" (enxuta) e "cliente" (ferramentas de teste)
├── gerar_evidencias.ps1        # gera todos os logs de evidência (Windows)
├── config/
│   ├── sshd_config             # SSH endurecido
│   └── nginx-portal.conf       # Portal da Transparência (HTTP→HTTPS)
├── portal/
│   └── index.html              # página de exemplo do portal
├── scripts/
│   ├── firewall.sh             # ENTREGÁVEL: firewall iptables (iniciar | parar | status)
│   ├── verifica_integridade.sh # ENTREGÁVEL: auditoria SHA-256 (init | check)
│   ├── gpg_demo.sh             # chaves GPG, assinatura e troca cifrada
│   ├── entrypoint-servidor.sh  # inicialização do servidor (substitui o systemd)
│   ├── entrypoint-atacante.sh  # rota do atacante até a LAN via firewall
│   ├── entrypoint-interno.sh   # rota padrão via firewall + par de chaves do administrador
│   ├── teste_forca_bruta.sh    # simulação de força bruta no SSH (roda no atacante)
│   └── teste_dos.sh            # simulação de DoS no portal (roda no atacante)
├── entregaveis/
│   ├── chave_publica_grupo8.asc  # ENTREGÁVEL: chave pública GPG do grupo
│   └── credenciais.env.asc       # arquivo de credenciais cifrado e assinado
├── evidencias/                 # ENTREGÁVEL: logs de teste (01 a 13, mais 08b)
│   └── prints/                 # capturas de tela usadas nas Figuras 2 a 8 do relatório
└── docs/
    └── RELATORIO_TECNICO.pdf   # ENTREGÁVEL: relatório técnico unificado
```

## 6. Requisito do trabalho → onde é atendido

| Requisito | Onde | Evidência |
| --- | --- | --- |
| Relatório de ameaças (2 vetores, NIC.br e CrowdStrike 2026) | [docs/RELATORIO_TECNICO.pdf](docs/RELATORIO_TECNICO.pdf), seção 2 | — |
| Capítulo da PSI (controle de acesso, auditoria, uso aceitável) | [docs/RELATORIO_TECNICO.pdf](docs/RELATORIO_TECNICO.pdf), seção 3 | — |
| IP estático na LAN e na WAN + roteamento estático | `docker-compose.yml` (`ipv4_address`, `ip_forward`) + entrypoints (`ip route`) | `01_rede_roteamento.txt` |
| `firewall.sh` com DROP padrão em INPUT e FORWARD | `scripts/firewall.sh`, passo 2 | `11_firewall_regras.txt` |
| Liberar só as portas necessárias (80, 443, 2222) | `scripts/firewall.sh`, passos 7 a 9 | `02` e `03` (Nmap antes/depois), `04` |
| Proteção contra varredura de portas | `scripts/firewall.sh`, passo 4 | `05_varreduras_furtivas.txt` |
| Rate-limiting por IP de origem contra força bruta/DoS | `scripts/firewall.sh`, passos 5, 7 e 8 + `MaxAuthTries`/`MaxStartups` | `08_forca_bruta_rate_limit.txt`, `08b_dos_portal_rate_limit.txt` |
| SSH: porta, sem root, `AllowUsers`, só chave | `config/sshd_config` | `06_ssh_root_bloqueado.txt`, `07_ssh_somente_chave.txt` |
| Permissões de `/etc` e `/var/log` | `scripts/entrypoint-servidor.sh`, passo 2 | `13_hardening_so.txt` |
| Remoção de pacotes desnecessários e atualização | `Dockerfile` (alvo `servidor`, `apt-get upgrade`, `purge`, `autoremove`) | `13_hardening_so.txt` |
| Elevação de privilégio rastreável | `Dockerfile` (`/etc/sudoers.d/secadmin` com `logfile`) | `13_hardening_so.txt` |
| GPG: gerar e assinar chaves, troca cifrada de credenciais | `scripts/gpg_demo.sh` | `09_gpg_chaves_e_troca_cifrada.txt` |
| Chave pública GPG do grupo | `entregaveis/chave_publica_grupo8.asc` | — |
| Hash SHA-256 periódico de passwd, shadow, regras do iptables, portal, nginx e SSH | `scripts/verifica_integridade.sh` + cron | `10_integridade_sha256.txt` |
| Diagramas | Seções 1 e 2 deste README e Figura 1 do relatório (seção 4.2) | — |

## 7. Evidências

### 7.1 Geração automática (Windows)

Com o laboratório no ar, um único comando executa todos os testes e grava os logs em `evidencias/` (cerca de 3 minutos, porque espera o cron detectar a alteração sozinho):

```powershell
powershell -ExecutionPolicy Bypass -File .\gerar_evidencias.ps1
```

### 7.2 Comandos individuais (qualquer sistema)

**Nmap antes e depois do firewall**

```bash
docker compose exec servidor /scripts/firewall.sh parar
docker compose exec atacante nmap -Pn -p 1-1024,2222,3306,5432 10.88.0.10
docker compose exec servidor /scripts/firewall.sh iniciar
docker compose exec atacante nmap -Pn -p 1-1024,2222,3306,5432 10.88.0.10
```

Antes: 80, 443 e 2222 `open` e as demais `closed` (o servidor responde e se revela). Depois: 80, 443 e 2222 `open` e as demais `filtered` (descartadas sem resposta).

**LAN protegida (FORWARD)**

```bash
docker compose exec atacante nmap -Pn -p 22,80,443,445,3389 10.88.1.20
docker compose exec interno nmap -Pn -p 22,53,80,443,445,3389 10.88.0.20
```

Da WAN para a LAN tudo fica `filtered`. Da LAN para a WAN, 53/80/443 aparecem `closed` (o pacote atravessou o firewall e o destino respondeu) e as demais `filtered`.

**Varreduras furtivas e contadores das regras**

```bash
docker compose exec atacante nmap -Pn -sX -p 80,443,2222 10.88.0.10
docker compose exec servidor /scripts/firewall.sh status
```

**SSH como root bloqueado**

```bash
docker compose exec atacante ssh -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.88.0.10
docker compose logs servidor
```

Resultado: `root@10.88.0.10: Permission denied (publickey).` No log: `User root from 10.88.0.20 not allowed because not listed in AllowUsers`.

**SSH do administrador com chave (abre um shell como secadmin)**

```bash
docker compose exec interno ssh -p 2222 -o StrictHostKeyChecking=accept-new secadmin@10.88.1.10
```

**Força bruta x rate-limiting**

```bash
docker compose exec atacante /scripts/teste_forca_bruta.sh
```

As 5 primeiras conexões chegam ao sshd e o login de root é negado. Da 6ª em diante o firewall descarta os pacotes. O limite volta a liberar 1 conexão a cada 20 segundos.

**DoS no portal x rate-limiting (rode os dois comandos em terminais diferentes, ao mesmo tempo)**

```bash
docker compose exec atacante /scripts/teste_dos.sh 400
docker compose exec interno curl -sk -o /dev/null -w "%{http_code}" https://10.88.1.10
```

Das 400 conexões simultâneas vindas do atacante, só a rajada de cerca de 100 mais 50 por segundo são aceitas e o resto é descartado. A LAN continua recebendo `200`, porque cada IP de origem tem a própria cota.

**Cidadão atendido durante um SYN flood**

```bash
docker compose exec servidor /scripts/firewall.sh iniciar
docker compose exec atacante ip addr add 10.88.0.21/24 dev eth0
docker compose exec -d atacante timeout 15 nping --tcp -p 443 --flags syn --rate 5000 -c 0 -q 10.88.0.10
docker compose exec atacante curl -sk --interface 10.88.0.21 -m 2 -o /dev/null -w "%{http_code}\n" https://10.88.0.10
docker compose exec servidor /scripts/firewall.sh status
```

O atacante (`10.88.0.20`) dispara milhares de SYN por segundo contra a porta 443 durante 15 segundos. Enquanto isso, o `curl` com origem no cidadão (`10.88.0.21`) recebe `200`. Rode o `curl` algumas vezes durante o ataque. No `status`, o contador da política DROP mostra os pacotes descartados do atacante.

**Flood de ping**

```bash
docker compose exec atacante ping -c 40 -i 0.05 10.88.0.10
```

Cerca de 85% dos pacotes se perdem, enquanto um `ping` normal (1 por segundo) não perde nenhum.

**GPG: chaves, assinatura e troca cifrada**

```bash
docker compose exec servidor /scripts/gpg_demo.sh
```

Gera `entregaveis/chave_publica_grupo8.asc` e `entregaveis/credenciais.env.asc`, mostra a decifragem pelo admin2 com `Good signature from "Administrador admin1..."` e a falha do intruso (`No secret key`). Cada execução cria chaves novas e regrava os dois arquivos, por isso o commit da versão final de `entregaveis/` deve ser feito junto com as evidências.

**Detecção de alteração por SHA-256**

```bash
docker compose exec servidor useradd intruso
docker compose exec servidor /scripts/verifica_integridade.sh check
docker compose exec servidor userdel intruso
docker compose exec servidor /scripts/verifica_integridade.sh check
```

O primeiro `check` mostra o alerta em vermelho com `/etc/passwd: FAILED` e `/etc/shadow: FAILED`. Mesmo sem rodar o `check`, o cron detecta a alteração em até 1 minuto e o alerta aparece em `docker compose logs -f servidor`. Uma regra inserida no firewall (`iptables -I INPUT 1 -j ACCEPT`), uma mudança na página do portal ou no `sshd_config` também são detectadas. Depois de uma alteração **autorizada**, o administrador grava a nova linha de base com `verifica_integridade.sh init`.

**Hardening e elevação de privilégio rastreável**

```bash
docker compose exec servidor ls -ld /etc /etc/shadow /var/log /root
docker compose exec servidor sh -c "which nmap telnet ftp curl || echo nenhum-encontrado"
docker compose exec interno ssh -p 2222 -o BatchMode=yes secadmin@10.88.1.10 sudo -n id -un
docker compose exec servidor tail -n 2 /var/log/sudo.log
```

O servidor não tem ferramentas de ataque nem clientes legados (`nenhum-encontrado`). O `secadmin` entra com a própria chave, vira `root` pelo `sudo` e o comando fica registrado em `/var/log/sudo.log`.

### 7.3 Prints

As capturas de tela ficam em [evidencias/prints/](evidencias/prints/) e são as mesmas figuras do relatório.

| Print | Figura do relatório | Evidência |
| --- | --- | --- |
| [01_nmap_antes.png](evidencias/prints/01_nmap_antes.png) | Figura 2 - Nmap antes do firewall | `02_nmap_antes_firewall.txt` |
| [02_nmap_depois.png](evidencias/prints/02_nmap_depois.png) | Figura 3 - Nmap depois do firewall | `03_nmap_depois_firewall.txt` |
| [03_ssh_root_bloqueado.png](evidencias/prints/03_ssh_root_bloqueado.png) | Figura 4 - Tentativa de SSH como root bloqueada | `06_ssh_root_bloqueado.txt` |
| [04_gpg_decifragem.png](evidencias/prints/04_gpg_decifragem.png) | Figura 5 - Decifragem do arquivo GPG | `09_gpg_chaves_e_troca_cifrada.txt` |
| [05_hash_alerta.png](evidencias/prints/05_hash_alerta.png) | Figura 6 - Detecção automática de alteração via SHA-256 | `10_integridade_sha256.txt` |
| [06_cidadao_durante_ataque.png](evidencias/prints/06_cidadao_durante_ataque.png) | Figura 7 - Cidadão atendido durante o ataque ao portal | `08b_dos_portal_rate_limit.txt` |
| [07_hardening_sudo.png](evidencias/prints/07_hardening_sudo.png) | Figura 8 - Hardening e elevação de privilégio rastreável | `13_hardening_so.txt` |

## 8. Decisões de projeto

| Decisão | Motivo |
| --- | --- |
| Duas imagens (`servidor` e `cliente`) no mesmo Dockerfile | O servidor não carrega ferramentas de ataque como o nmap, o que atende à "remoção de pacotes desnecessários". |
| `cap_add: NET_ADMIN` em vez de `privileged: true` | Menor privilégio: o container ganha só o controle da própria rede. |
| Portas 80, 443 e 2222 | 443 é o Portal da Transparência, 80 só redireciona para HTTPS e 2222 é o SSH administrativo. O servidor não hospeda DNS nem banco, então 53 e as portas de banco ficam fechadas na entrada. |
| `hashlimit` por IP de origem, com `limit` por interface como reserva | Cada IP de origem tem a própria cota, então um atacante esgota só a dele e o cidadão continua sendo atendido (evidência `08b`). Ao iniciar, o script testa se o kernel tem o módulo `hashlimit`. Se não tiver, aplica um limite por interface e avisa na tela. |
| `sudo` com `logfile` para o `secadmin` | Não existe login direto do root, e toda elevação de privilégio fica registrada com usuário, pasta e comando. |
| Firewall não limpa a tabela `nat` | O Docker mantém ali o DNS interno do container e o laboratório não usa NAT. |
| Regras salvas sem data e sem contadores | O `iptables-save` muda a cada execução por causa da data e dos contadores. Normalizado, o hash só muda quando as regras mudam (sem alarme falso). |
| Integridade monitora o arquivo salvo e as regras em vigor | Um invasor pode alterar o firewall em execução sem tocar no arquivo salvo. |
| Chave SSH gerada na estação do administrador | A chave privada nunca sai do `interno`. Só a pública vai, por volume, para o servidor, montado somente leitura (nem um invasor no servidor consegue incluir chaves). |
| Chaves de host SSH e certificado TLS gerados na 1ª inicialização | Se ficassem na imagem, todos que usassem a imagem teriam a mesma chave privada. |
| `UsePAM no` | Não há systemd/logind no container e a autenticação é só por chave. Por isso a conta `secadmin` tem senha `*` (nenhuma senha válida, mas conta não travada). |
| Redes com `enable_ipv6: false` | O firewall é IPv4. Sem isso o Docker Desktop entrega IPv6 aos containers e esse tráfego escaparia das regras. |
| `.gitattributes` com `eol=lf` | No Windows o Git pode gravar CRLF, o que quebra scripts bash e o `sshd_config`. |

## 9. Diferenças entre o container e um Ubuntu Server em VM

| Tema | Ubuntu Server em VM | Este laboratório |
| --- | --- | --- |
| IP estático | `netplan` em `/etc/netplan/*.yaml` (`dhcp4: false`, `addresses`, `routes`) | `ipv4_address` no Compose, porque o netplan não roda em container |
| Rotas estáticas | `routes:` no netplan | `ip route replace` nos entrypoints |
| Serviços | `systemctl enable --now ssh nginx cron` | `entrypoint-servidor.sh` sobe cada serviço, porque não há systemd |
| Porta do SSH | No Ubuntu 22.10+ o SSH usa ativação por socket: após mudar a porta, `systemctl daemon-reload` e `systemctl restart ssh.socket` | `sshd -D` lê a diretiva `Port` direto |
| `UsePAM` | `yes` (com `PasswordAuthentication no` e `KbdInteractiveAuthentication no`) | `no` (sem systemd/logind) |
| Persistência do firewall | `iptables-persistent` lê `/etc/iptables/rules.v4` no boot | O entrypoint reaplica `firewall.sh` a cada inicialização |
| Logs do iptables (`LOG`) | `/var/log/kern.log` | O kernel não exibe `LOG` de containers, então a prova são os contadores (`firewall.sh status`) |
| Tarefa periódica | cron ou systemd timer | cron iniciado pelo entrypoint |
| Atualizações | `apt update && apt upgrade` periódico ou `unattended-upgrades` | `apt-get upgrade` na construção da imagem (`docker compose build --pull` atualiza) |

## 10. Solução de problemas

| Sintoma | Causa e solução |
| --- | --- |
| `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED` ao entrar por SSH | O servidor foi recriado e gerou chaves de host novas. O SSH avisa porque isso também é o sinal de um ataque man-in-the-middle. No laboratório: `docker compose exec interno ssh-keygen -R "[10.88.1.10]:2222"` |
| `bash\r: No such file or directory` | Arquivo salvo com CRLF. O `.gitattributes` evita isso no clone e o Dockerfile remove `\r`. Reconstrua com `docker compose up -d --build`. |
| SSH do atacante não responde (timeout) | Limite de conexões atingido (comportamento esperado). Aguarde 20 s por conexão ou reaplique o firewall com `firewall.sh iniciar`. |
| `verifica_integridade.sh check` acusa alteração após mudança legítima | Rode `docker compose exec servidor /scripts/verifica_integridade.sh init` para gravar a nova linha de base. |
| Mudou um script e nada aconteceu | Os scripts são copiados para a imagem. Rode `docker compose up -d --build`. |
| Servidor para logo ao subir com erro do iptables (`nf_tables`) | Kernel do host sem nf_tables (raro, só em sistemas antigos). Troque para o backend legado: acrescente `update-alternatives --set iptables /usr/sbin/iptables-legacy` no início do `entrypoint-servidor.sh` e reconstrua. |

## 11. Referências

- Docker: [redes no Compose e IP estático](https://docs.docker.com/reference/compose-file/networks/), [packet filtering e firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- SEED Labs: [roteador entre duas LANs com Compose](https://github.com/seed-labs/seed-labs/blob/master/manuals/docker/compose-twolans.md)
- Netfilter: [iptables-extensions (hashlimit, limit, conntrack)](https://ipset.netfilter.org/iptables-extensions.man.html)
- nginx: [módulo limit_req](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html)
- Ubuntu: [OpenSSH Server](https://ubuntu.com/server/docs/how-to/security/openssh-server/), [SSH com ativação por socket](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189), [Netplan](https://netplan.readthedocs.io/)
- OpenBSD: [sshd_config(5)](https://man.openbsd.org/sshd_config)
- GnuPG: [gerenciamento de chaves OpenPGP](https://gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html)
- NIST: [FIPS 180-4 (SHA-256)](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [SP 800-41 (firewalls)](https://csrc.nist.gov/pubs/sp/800/41/r1/final)
- CERT.br/NIC.br: [Cartilha de Segurança para Internet](https://cartilha.cert.br/), [ransomware](https://cartilha.cert.br/ransomware/), [boas práticas contra DDoS](https://bcp.nic.br/ddos)
- CrowdStrike: [2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/)
