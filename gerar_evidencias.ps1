# =============================================================================
# gerar_evidencias.ps1 — Gera TODOS os logs de evidência do laboratório (Windows / PowerShell)
# Grupo 8 — Órgão Público Municipal
#
# Pré-requisito: laboratório no ar ->  docker compose up -d --build
# Uso:           powershell -ExecutionPolicy Bypass -File .\gerar_evidencias.ps1
# Resultado:     arquivos .txt na pasta .\evidencias (um por requisito). Duração: ~3 minutos.
# Em Linux/macOS, os mesmos comandos estão no README (seção "Evidências"), um por um.
# =============================================================================

# Erros de comandos externos não interrompem o script (várias falhas são o resultado ESPERADO, ex.: root negado).
$ErrorActionPreference = 'Continue'
# Pasta de saída das evidências (ao lado deste script).
$pasta = Join-Path $PSScriptRoot 'evidencias'
# Cria a pasta se não existir (Out-Null esconde a mensagem do PowerShell).
New-Item -ItemType Directory -Force -Path $pasta | Out-Null
# Codificação UTF-8 sem BOM (padrão do Git/Linux).
$utf8 = New-Object System.Text.UTF8Encoding $false
# Caractere ESC: usado para remover os códigos de cor ANSI do texto salvo.
$esc = [char]27

# Espera o servidor terminar de subir: a linha de base de integridade é o último passo do entrypoint.
# Sem essa espera, rodar o script logo depois do "docker compose up" pega o servidor pela metade.
Write-Host "Aguardando o servidor terminar de subir..."
for ($i = 0; $i -lt 30; $i++) {
    # "test -f" devolve 0 quando o arquivo existe.
    docker exec segtrab-servidor test -f /var/lib/integridade/baseline.sha256 2>$null
    # Arquivo existe: o servidor está pronto.
    if ($LASTEXITCODE -eq 0) { break }
    # Ainda não: espera 1 segundo e tenta de novo (no máximo 30 vezes).
    Start-Sleep -Seconds 1
}

# Começa um arquivo de evidência novo, com título e data/hora.
function Novo-Arquivo([string]$nome, [string]$titulo) {
    # Caminho completo do arquivo (variável de script: as outras funções escrevem nele).
    $script:arquivo = Join-Path $pasta $nome
    # Data em UTC, o mesmo fuso usado dentro dos containers (os horários batem com os logs).
    $cabecalho = "# $titulo`n# Gerado em: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC`n`n"
    # Grava (sobrescreve) o arquivo.
    [System.IO.File]::WriteAllText($script:arquivo, $cabecalho, $utf8)
    # Mostra o progresso na tela.
    Write-Host "-> $nome"
}

# Executa um comando dentro de um container e anexa comando + saída ao arquivo atual.
function Exec([string]$container, [string[]]$comando) {
    # Argumentos com espaço aparecem entre aspas simples, para o log mostrar o comando exato.
    $exibicao = ($comando | ForEach-Object { if ($_ -match '\s') { "'$_'" } else { $_ } }) -join ' '
    # Linha que documenta o que foi executado.
    $texto = "`$ docker exec $container $exibicao`n"
    # Executa; "$_" converte também as linhas de erro (stderr) em texto simples.
    $saida = & docker exec $container @comando 2>&1 | ForEach-Object { "$_" }
    # Junta as linhas, remove "\r" e códigos de cor.
    $texto += (($saida -join "`n") -replace "`r", '' -replace "$esc\[[0-9;]*m", '') + "`n`n"
    # Anexa ao arquivo.
    [System.IO.File]::AppendAllText($script:arquivo, $texto, $utf8)
}

# Anexa um comentário explicativo ("## ...") ao arquivo atual.
function Nota([string]$texto) {
    # Grava a nota em uma linha própria.
    [System.IO.File]::AppendAllText($script:arquivo, "## $texto`n", $utf8)
}

# Anexa linhas já capturadas (ex.: trechos do log do container) ao arquivo atual.
function Anexar([string[]]$linhas) {
    # Junta as linhas e remove códigos de cor.
    $texto = ($linhas -join "`n") -replace "$esc\[[0-9;]*m", ''
    # Grava no arquivo.
    [System.IO.File]::AppendAllText($script:arquivo, $texto + "`n`n", $utf8)
}

# --- 01: Rede e roteamento estático ---------------------------------------------
# Cria o arquivo da evidência 01.
Novo-Arquivo '01_rede_roteamento.txt' 'IPs estaticos e tabela de roteamento dos 3 hosts'
# Repete para os 3 containers.
foreach ($c in 'segtrab-servidor', 'segtrab-atacante', 'segtrab-interno') {
    # Interfaces com IPv4.
    Exec $c @('ip', '-brief', '-4', 'addr', 'show')
    # Tabela de roteamento.
    Exec $c @('ip', 'route', 'show')
}
# Confirma que o roteamento IPv4 está ligado no servidor.
Exec 'segtrab-servidor' @('sysctl', 'net.ipv4.ip_forward')

# --- 02: Nmap ANTES do firewall -------------------------------------------------
# Cria o arquivo da evidência 02.
Novo-Arquivo '02_nmap_antes_firewall.txt' 'Nmap ANTES do firewall (regras removidas temporariamente)'
# Remove o firewall (tudo liberado).
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'parar')
# Explica o que observar.
Nota 'Sem firewall: portas sem servico respondem "closed" (o servidor se revela) e a LAN fica alcancavel pela WAN.'
# Varredura do servidor a partir da WAN.
Exec 'segtrab-atacante' @('nmap', '-Pn', '-p', '1-1024,2222,3306,5432', '10.88.0.10')
# Varredura do host interno a partir da WAN.
Exec 'segtrab-atacante' @('nmap', '-Pn', '-p', '22,80,443,445,3389', '10.88.1.20')

# --- 03: Nmap DEPOIS do firewall ------------------------------------------------
# Cria o arquivo da evidência 03.
Novo-Arquivo '03_nmap_depois_firewall.txt' 'Nmap DEPOIS do firewall (firewall.sh iniciar)'
# Reaplica o firewall.
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'iniciar')
# Explica o que observar.
Nota 'Com firewall: so 80, 443 e 2222 abertas; o resto "filtered" (descartado sem resposta). A LAN fica inalcancavel.'
# Mesma varredura do servidor, agora com firewall.
Exec 'segtrab-atacante' @('nmap', '-Pn', '-p', '1-1024,2222,3306,5432', '10.88.0.10')
# Mesma varredura do host interno, agora com firewall.
Exec 'segtrab-atacante' @('nmap', '-Pn', '-p', '22,80,443,445,3389', '10.88.1.20')

# --- 04: FORWARD controlado LAN -> WAN ------------------------------------------
# Cria o arquivo da evidência 04.
Novo-Arquivo '04_forward_lan_para_wan.txt' 'Saida da LAN controlada pela cadeia FORWARD'
# Explica a diferença entre "closed" e "filtered".
Nota '"closed" = o pacote ATRAVESSOU o firewall e o destino respondeu; "filtered" = barrado pelo firewall.'
# TCP: só 53, 80 e 443 atravessam.
Exec 'segtrab-interno' @('nmap', '-Pn', '-p', '22,53,80,443,445,3389', '10.88.0.20')
# UDP: só 53 atravessa.
Exec 'segtrab-interno' @('nmap', '-Pn', '-sU', '-p', '53,161', '10.88.0.20')

# --- 05: Varreduras furtivas ----------------------------------------------------
# Cria o arquivo da evidência 05.
Novo-Arquivo '05_varreduras_furtivas.txt' 'Protecao contra port scanning (NULL, XMAS, FIN, ACK)'
# Reaplica o firewall: as regras são recriadas com os contadores zerados, para medir só estas varreduras.
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'iniciar')
# NULL scan (pacotes sem flags).
Exec 'segtrab-atacante' @('nmap', '-Pn', '-sN', '-p', '80,443,2222', '10.88.0.10')
# XMAS scan (FIN+PSH+URG).
Exec 'segtrab-atacante' @('nmap', '-Pn', '-sX', '-p', '80,443,2222', '10.88.0.10')
# FIN scan (só FIN).
Exec 'segtrab-atacante' @('nmap', '-Pn', '-sF', '-p', '80,443,2222', '10.88.0.10')
# ACK scan (só ACK, usado para mapear firewalls).
Exec 'segtrab-atacante' @('nmap', '-Pn', '-sA', '-p', '80,443,2222', '10.88.0.10')
# Explica os contadores.
Nota 'Contadores: regra 2 = NULL scan, regra 4 = XMAS scan, regra 7 (INVALID) e regra 8 (conexao nova sem SYN) = FIN e ACK scans.'
# Regras com contadores de pacotes.
Exec 'segtrab-servidor' @('iptables', '-L', 'INPUT', '-n', '-v', '--line-numbers')

# --- 06: SSH como root bloqueado ------------------------------------------------
# Cria o arquivo da evidência 06.
Novo-Arquivo '06_ssh_root_bloqueado.txt' 'Tentativa de SSH como root (bloqueada)'
# Tentativa do atacante como root (-T: sem terminal; LogLevel=ERROR: sem avisos que não são o resultado).
Exec 'segtrab-atacante' @('ssh', '-T', '-p', '2222', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR', 'root@10.88.0.10')
# Título do trecho de log.
Nota 'Log do sshd no servidor (LogLevel VERBOSE):'
# Registro da recusa no log do servidor (as últimas linhas que citam root).
Anexar (docker logs --tail 50 segtrab-servidor 2>&1 | ForEach-Object { "$_" } | Select-String -Pattern 'root' | ForEach-Object { "$_" })
# Título da configuração efetiva.
Nota 'Configuracao efetiva do sshd (sshd -T):'
# (sem aspas internas de propósito: o PowerShell 5.1 corrompe aspas duplas dentro de argumentos)
Exec 'segtrab-servidor' @('sh', '-c', 'sshd -T | grep -e ^port -e ^permitrootlogin -e ^allowusers -e ^pubkeyauthentication -e ^authenticationmethods -e ^passwordauthentication -e ^kbdinteractiveauthentication -e ^maxauthtries -e ^usepam')

# --- 07: SSH somente por chave --------------------------------------------------
# Cria o arquivo da evidência 07.
Novo-Arquivo '07_ssh_somente_chave.txt' 'SSH: administrador entra com chave; senha e recusada'
# Administrador na LAN com a chave privada dele: entra.
Exec 'segtrab-interno' @('ssh', '-p', '2222', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', 'secadmin@10.88.1.10', 'echo LOGIN-OK; whoami; hostname')
# Mesmo usuário tentando por senha: o servidor só oferece "publickey".
Exec 'segtrab-atacante' @('ssh', '-T', '-p', '2222', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR', '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive', 'secadmin@10.88.0.10')

# --- 08: Força bruta x rate-limiting --------------------------------------------
# Cria o arquivo da evidência 08.
Novo-Arquivo '08_forca_bruta_rate_limit.txt' 'Forca bruta no SSH x rate-limiting do firewall'
# Reaplicar o firewall recria as regras e enche de novo o "balde" de 5 conexões (teste previsível).
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'iniciar')
# 8 tentativas seguidas de SSH como root.
Exec 'segtrab-atacante' @('/scripts/teste_forca_bruta.sh')
# Explica os contadores.
Nota 'Contadores da regra SSH da WAN (aceitas) e da politica DROP (descartadas):'
# Regras com contadores de pacotes.
Exec 'segtrab-servidor' @('iptables', '-L', 'INPUT', '-n', '-v', '--line-numbers')

# --- 08b: DoS no portal x rate-limiting -----------------------------------------
# Cria o arquivo da evidência 08b.
Novo-Arquivo '08b_dos_portal_rate_limit.txt' 'DoS no Portal da Transparencia x rate-limiting por IP de origem'
# Reaplica o firewall para começar com o "balde" do portal cheio.
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'iniciar')
# Explica o teste.
Nota 'O ataque roda em segundo plano no atacante enquanto a LAN acessa o portal:'
# -d: roda o ataque em segundo plano dentro do atacante e grava o resultado em /tmp/dos.txt.
& docker exec -d segtrab-atacante bash -c '/scripts/teste_dos.sh 400 > /tmp/dos.txt 2>&1'
# Dá tempo para o ataque começar.
Start-Sleep -Milliseconds 400
# Acesso de um servidor público pela LAN DURANTE o ataque: deve responder normalmente.
Exec 'segtrab-interno' @('curl', '-sk', '-o', '/dev/null', '-w', 'LAN durante o ataque: HTTP %{http_code} em %{time_total}s', 'https://10.88.1.10')
# Espera o ataque terminar (cada conexão descartada desiste em 2 s).
Start-Sleep -Seconds 5
# Título do resultado.
Nota 'Resultado do ataque vindo da WAN:'
# Quantas conexões foram aceitas e quantas descartadas.
Exec 'segtrab-atacante' @('cat', '/tmp/dos.txt')
# Teste do "cidadão inocente": um SYN flood vindo de 10.88.0.20 não pode tirar o portal do ar para outro IP.
Nota 'SYN flood (nping, milhares de pacotes/s) de 10.88.0.20 enquanto um cidadao em 10.88.0.21 acessa o portal:'
# Dá ao atacante um segundo IP na WAN para simular o cidadão (sem criar outro container).
Exec 'segtrab-atacante' @('sh', '-c', 'ip addr add 10.88.0.21/24 dev eth0 2>/dev/null; ip -brief -4 addr show eth0')
# Reaplica o firewall para começar com todos os baldes cheios.
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'iniciar')
# Flood em segundo plano por 15 s (-c 0 = sem fim, quem encerra é o timeout).
& docker exec -d segtrab-atacante timeout 15 nping --tcp -p 443 --flags syn --rate 5000 -c 0 -q 10.88.0.10
# Dá tempo para o flood começar.
Start-Sleep -Seconds 2
# 5 acessos do cidadão durante o flood: com limite POR IP todos devem dar HTTP 200.
Exec 'segtrab-atacante' @('sh', '-c', 'for i in 1 2 3 4 5; do curl -sk --interface 10.88.0.21 -m 2 -o /dev/null -w ''cidadao 10.88.0.21: HTTP %{http_code}\n'' https://10.88.0.10; done')
# Pacotes do flood descartados (contador da política DROP).
Exec 'segtrab-servidor' @('sh', '-c', 'iptables -L INPUT -n -v | head -1')
# Espera o flood terminar.
Start-Sleep -Seconds 14
# Explica o teste de ping.
Nota 'Flood de ping: 40 pings em 2 s (limite de 1/s com rajada de 4).'
# -i 0.05: um ping a cada 50 ms; -q: mostra só o resumo.
Exec 'segtrab-atacante' @('ping', '-c', '40', '-i', '0.05', '-q', '10.88.0.10')
# Explica os contadores.
Nota 'Contadores: regras 9 e 10 (ping) aceitaram e descartaram, regra 14 (portal WAN) aceitou so o limite de cada IP e o excesso caiu na politica DROP.'
# Regras com contadores de pacotes.
Exec 'segtrab-servidor' @('iptables', '-L', 'INPUT', '-n', '-v', '--line-numbers')

# --- 09: GPG --------------------------------------------------------------------
# Cria o arquivo da evidência 09.
Novo-Arquivo '09_gpg_chaves_e_troca_cifrada.txt' 'GPG: geracao, assinatura, troca cifrada e decifragem'
# Demonstração completa (gera também os arquivos da pasta entregaveis/).
Exec 'segtrab-servidor' @('/scripts/gpg_demo.sh')

# --- 10: Integridade SHA-256 ----------------------------------------------------
# Cria o arquivo da evidência 10.
Novo-Arquivo '10_integridade_sha256.txt' 'Deteccao automatica de alteracao por hash SHA-256'
# Estado aprovado.
Exec 'segtrab-servidor' @('/scripts/verifica_integridade.sh', 'check')
# Explica o ataque simulado 1.
Nota 'Ataque simulado 1: criacao de usuario nao autorizado (altera /etc/passwd e /etc/shadow).'
# Cria um usuário sem passar pela gestão de mudanças.
Exec 'segtrab-servidor' @('useradd', 'intruso')
# Avisa da espera.
Nota 'Aguardando a verificacao automatica do cron (ate 60 s)...'
# Espera o cron rodar sozinho (ele roda a cada minuto).
Start-Sleep -Seconds 65
# Título do alerta automático.
Nota 'Alerta emitido AUTOMATICAMENTE pelo cron no log do container (docker logs):'
# Linhas de alerta que o cron escreveu no log do container no último minuto.
Anexar (docker logs --since 70s segtrab-servidor 2>&1 | ForEach-Object { "$_" } | Select-String -Pattern 'ALERTA|FAILED' | ForEach-Object { "$_" })
# Explica o ataque simulado 2.
Nota 'Ataque simulado 2: regra "backdoor" inserida no firewall em execucao.'
# Abre a porta 4444 direto no kernel, sem tocar no arquivo salvo.
Exec 'segtrab-servidor' @('iptables', '-I', 'INPUT', '1', '-p', 'tcp', '--dport', '4444', '-j', 'ACCEPT')
# A verificação detecta a regra nova.
Exec 'segtrab-servidor' @('/scripts/verifica_integridade.sh', 'check')
# Explica a correção.
Nota 'Correcao: remove o usuario e reaplica o firewall aprovado -> integridade volta a OK.'
# Remove o usuário intruso.
Exec 'segtrab-servidor' @('userdel', 'intruso')
# Reaplica as regras aprovadas (remove a backdoor).
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'iniciar')
# Verifica de novo: deve voltar a OK.
Exec 'segtrab-servidor' @('/scripts/verifica_integridade.sh', 'check')
# Título da trilha de auditoria.
Nota 'Trilha de auditoria (/var/log/integridade.log):'
# Últimas linhas do log de integridade.
Exec 'segtrab-servidor' @('tail', '-n', '15', '/var/log/integridade.log')

# --- 11: Regras do firewall -----------------------------------------------------
# Cria o arquivo da evidência 11.
Novo-Arquivo '11_firewall_regras.txt' 'Regras em vigor (com contadores) e regras salvas'
# Regras em vigor com contadores.
Exec 'segtrab-servidor' @('/scripts/firewall.sh', 'status')
# Arquivo de regras salvas (monitorado pelo SHA-256).
Exec 'segtrab-servidor' @('cat', '/etc/iptables/rules.v4')

# --- 12: Portal da Transparência ------------------------------------------------
# Cria o arquivo da evidência 12.
Novo-Arquivo '12_portal_https.txt' 'Portal da Transparencia: HTTP redireciona para HTTPS'
# Cabeçalhos da porta 80 (redirecionamento 301).
Exec 'segtrab-atacante' @('curl', '-sI', 'http://10.88.0.10')
# Cabeçalhos da porta 443 (-k aceita o certificado autoassinado do laboratório).
Exec 'segtrab-atacante' @('curl', '-skI', 'https://10.88.0.10')

# --- 13: Hardening do sistema operacional ---------------------------------------
# Cria o arquivo da evidência 13.
Novo-Arquivo '13_hardening_so.txt' 'Hardening do SO: permissoes, pacotes, atualizacoes e sudo'
# Permissões e donos dos diretórios e arquivos críticos.
Exec 'segtrab-servidor' @('ls', '-ld', '/etc', '/etc/passwd', '/etc/shadow', '/etc/ssh/sshd_config', '/var/log', '/root', '/etc/iptables/rules.v4')
# Ferramentas de ataque e clientes legados NÃO existem no servidor.
Nota 'Pacotes desnecessarios: nmap, telnet, ftp e curl nao existem no servidor (which nao encontra nenhum):'
Exec 'segtrab-servidor' @('sh', '-c', 'which nmap telnet ftp curl || echo nenhum-encontrado')
# Quantidade total de pacotes instalados (imagem enxuta).
Exec 'segtrab-servidor' @('sh', '-c', 'dpkg -l | grep -c ^ii')
# Atualizações: consulta o repositório e lista o que ainda poderia ser atualizado.
Nota 'Atualizacoes: lista vazia abaixo de Listing... = nenhum pacote pendente. Se aparecer algum, saiu atualizacao depois do ultimo build (docker compose build --no-cache resolve).'
Exec 'segtrab-servidor' @('sh', '-c', 'apt-get update -qq >/dev/null 2>&1 && apt list --upgradable 2>/dev/null || echo FALHA-sem-acesso-ao-repositorio; rm -rf /var/lib/apt/lists/*')
# Administrador vira root pelo sudo e o comando fica registrado.
Nota 'Elevacao rastreavel: secadmin entra com chave e usa sudo, e o comando fica em /var/log/sudo.log:'
Exec 'segtrab-interno' @('ssh', '-p', '2222', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', 'secadmin@10.88.1.10', 'sudo -n id -un')
Exec 'segtrab-servidor' @('tail', '-n', '2', '/var/log/sudo.log')

# Fim: mostra onde ficaram os arquivos.
Write-Host "Evidencias geradas em: $pasta"
