#!/usr/bin/env bash
# =============================================================================
# entrypoint-servidor.sh — Inicialização do servidor (roda a cada "docker compose up")
# Grupo 8 — Órgão Público Municipal
#
# Ordem: rede -> hardening do SO -> SSH -> portal HTTPS -> firewall -> integridade -> cron -> sshd.
# No container não existe systemd: este script faz o papel dele, subindo cada serviço na ordem certa.
# =============================================================================

# -e: aborta no primeiro erro | -u: erro ao usar variável inexistente | pipefail: erro em qualquer parte de um "|".
set -euo pipefail

# Marca no log do container o início da inicialização.
echo "[servidor] Inicializando..."

# -----------------------------------------------------------------------------
# 1) REDE E ROTEAMENTO ESTÁTICO
# Os IPs estáticos (10.88.0.10 na WAN e 10.88.1.10 na LAN) são definidos no docker-compose.yml.
# -----------------------------------------------------------------------------
# Rota padrão pela WAN: o gateway 10.88.0.1 faz o papel do provedor de internet.
ip route replace default via 10.88.0.1
# Mostra as interfaces com seus IPs (evidência do requisito de IP estático).
ip -brief -4 addr show
# Mostra a tabela de roteamento (evidência do requisito de roteamento estático).
ip route show

# -----------------------------------------------------------------------------
# 2) HARDENING DO SISTEMA OPERACIONAL: permissões de diretórios e arquivos críticos
# (atualização e remoção de pacotes desnecessários são feitas no Dockerfile)
# -----------------------------------------------------------------------------
# /etc pertence ao root; todos leem (programas precisam), só o root altera.
chown root:root /etc && chmod 755 /etc
# Contas de usuário: leitura para todos, escrita só para o root.
chown root:root /etc/passwd && chmod 644 /etc/passwd
# Hashes das senhas: só o root escreve e só o grupo shadow lê (ninguém mais).
chown root:shadow /etc/shadow && chmod 640 /etc/shadow
# /var/log: só o root lista e lê os logs (a trilha de auditoria não fica exposta a usuários comuns).
chown root:root /var/log && chmod 750 /var/log
# Arquivos de log: remove qualquer permissão de "outros" (o = others).
chmod -R o-rwx /var/log
# Pasta do root acessível só por ele.
chmod 700 /root

# -----------------------------------------------------------------------------
# 3) SSH ENDURECIDO
# -----------------------------------------------------------------------------
# Instala a configuração endurecida (permissão 600: só o root lê).
install -m 600 /config/sshd_config /etc/ssh/sshd_config
# Pasta de "separação de privilégios" exigida pelo sshd do Ubuntu.
install -d -m 755 /run/sshd
# Gera as chaves de host que faltarem (únicas por container; foram apagadas da imagem no Dockerfile).
ssh-keygen -A
# Valida a sintaxe do sshd_config antes de subir (com erro, o "set -e" interrompe aqui).
/usr/sbin/sshd -t

# -----------------------------------------------------------------------------
# 4) PORTAL DA TRANSPARÊNCIA (nginx com HTTPS)
# -----------------------------------------------------------------------------
# Gera o certificado TLS só na primeira inicialização (autoassinado: adequado para laboratório).
if [[ ! -f /etc/ssl/portal/portal.key ]]; then
  # Pasta do certificado acessível só pelo root (a chave privada fica protegida).
  install -d -m 700 /etc/ssl/portal
  # -x509: certificado autoassinado | rsa:2048: chave RSA de 2048 bits | -nodes: chave sem senha
  # (o nginx precisa abrir sozinho) | -days 365: validade de 1 ano | -subj: nome do portal.
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=portal.prefeitura.local" \
          -keyout /etc/ssl/portal/portal.key -out /etc/ssl/portal/portal.crt 2>/dev/null
  # Chave privada TLS legível só pelo root.
  chmod 600 /etc/ssl/portal/portal.key
fi
# Instala a configuração do portal.
install -m 644 /config/nginx-portal.conf /etc/nginx/conf.d/portal.conf
# Valida a configuração do nginx antes de iniciar.
nginx -t
# Inicia o nginx em segundo plano (portas 80 e 443).
nginx

# -----------------------------------------------------------------------------
# 5) FIREWALL PERIMETRAL
# -----------------------------------------------------------------------------
# Aplica as regras do firewall.sh e salva em /etc/iptables/rules.v4.
/scripts/firewall.sh iniciar

# -----------------------------------------------------------------------------
# 6) LINHA DE BASE DE INTEGRIDADE (SHA-256)
# -----------------------------------------------------------------------------
# Só cria a linha de base se ela ainda não existir: reiniciar o container não "apaga" uma alteração já detectada.
if [[ ! -f /var/lib/integridade/baseline.sha256 ]]; then
  # Registra os hashes do estado aprovado (contas + regras recém-aplicadas).
  /scripts/verifica_integridade.sh init
fi

# -----------------------------------------------------------------------------
# 7) VERIFICAÇÃO PERIÓDICA COM CRON (a cada minuto)
# A saída vai para /proc/1/fd/1 (saída do processo 1 = log do container), então os alertas
# aparecem em "docker compose logs -f servidor" e também ficam em /var/log/integridade.log.
# -----------------------------------------------------------------------------
# Cria o arquivo de agendamento do cron (o texto até "EOF" vai para dentro do arquivo).
cat > /etc/cron.d/integridade <<'EOF'
# Shell usado pelo cron para executar a tarefa.
SHELL=/bin/bash
# PATH completo: o iptables-save fica em /usr/sbin, que não está no PATH mínimo do cron.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# minuto hora dia mes dia-da-semana usuario comando  -> "* * * * *" = a cada minuto.
* * * * * root /scripts/verifica_integridade.sh check >> /proc/1/fd/1 2>&1
EOF
# O cron só aceita arquivos do root e sem permissão de escrita para outros.
chmod 644 /etc/cron.d/integridade
# Inicia o daemon do cron em segundo plano.
cron

# -----------------------------------------------------------------------------
# 8) SSHD EM PRIMEIRO PLANO
# -----------------------------------------------------------------------------
# Marca no log que tudo subiu.
echo "[servidor] Pronto: portal 80/443, SSH 2222, firewall ativo, integridade verificada a cada minuto."
# -D: não vira daemon (mantém o container vivo) | -e: logs na saída de erro (= docker compose logs).
# "exec" substitui este script pelo sshd, que passa a ser o processo principal do container.
exec /usr/sbin/sshd -D -e
