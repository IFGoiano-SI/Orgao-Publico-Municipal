# =============================================================================
# Dockerfile — Laboratório do Trabalho Final de Segurança da Informação (Grupo 8)
# Cenário: Órgão Público Municipal (Portal da Transparência / atendimento ao cidadão)
#
# DECISÃO DE DESIGN: um único Dockerfile com DOIS alvos (multi-stage build):
#   - "servidor": Ubuntu endurecido, só com os pacotes que o servidor realmente usa.
#   - "cliente" : imagem de testes (nmap, ssh) usada pelo atacante (WAN) e pelo host interno (LAN).
# Motivo: o requisito "remoção de pacotes desnecessários" fica atendido de verdade.
# Uma ferramenta de ataque como o nmap NÃO deve existir no servidor que estamos protegendo.
# =============================================================================

# -----------------------------------------------------------------------------
# Estágio "base": camada comum às duas imagens.
# -----------------------------------------------------------------------------
# Ubuntu Server 24.04 LTS (o mesmo sistema pedido no trabalho, com suporte até 2029).
FROM ubuntu:24.04 AS base

# Evita perguntas interativas do apt durante a construção da imagem.
ENV DEBIAN_FRONTEND=noninteractive

# Hardening: aplica TODAS as atualizações disponíveis (inclui as de segurança) já na construção.
# iproute2 -> comando "ip" (endereços e rotas); iputils-ping -> comando "ping" (testes de rede).
# --no-install-recommends -> não instala pacotes "recomendados" (menos software = menos superfície de ataque).
# rm -rf /var/lib/apt/lists/* -> apaga o cache do apt (imagem menor, sem índice velho de pacotes).
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# -----------------------------------------------------------------------------
# Estágio "servidor": firewall/roteador + serviços do órgão público.
# -----------------------------------------------------------------------------
FROM base AS servidor

# Pacotes estritamente necessários ao servidor:
#   iptables       -> firewall perimetral (firewall.sh)
#   openssh-server -> administração remota endurecida (porta 2222, só chave)
#   nginx          -> Portal da Transparência (HTTP 80 redireciona para HTTPS 443)
#   openssl        -> gera o certificado TLS do portal na primeira inicialização
#   gnupg          -> criptografia assimétrica GPG (gpg_demo.sh)
#   cron           -> agenda a verificação periódica de integridade SHA-256
#   sudo           -> o secadmin executa comandos de administrador sem existir login direto do root
# Depois da instalação:
#   apt-get purge  -> remove clientes legados inseguros (texto puro na rede), caso existam
#   autoremove     -> remove dependências órfãs que nenhum pacote usa mais
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables openssh-server nginx openssl gnupg cron sudo \
    && apt-get purge -y telnet ftp \
    && apt-get autoremove -y --purge \
    && rm -rf /var/lib/apt/lists/*

# Usuário administrativo ÚNICO liberado no SSH (AllowUsers secadmin).
# -m cria a pasta /home/secadmin; -s define o shell bash.
# usermod -p '*' -> a conta fica SEM senha válida (ninguém entra por senha), mas não fica "travada" (!).
# Isso é necessário porque usamos UsePAM no: sem PAM, o sshd recusa contas travadas até no login por chave.
RUN useradd -m -s /bin/bash secadmin \
    && usermod -p '*' secadmin

# Elevação de privilégio rastreável: o secadmin entra com a PRÓPRIA chave e depois vira root com sudo.
# NOPASSWD: a conta não tem senha (só chave), então o sudo não tem senha para pedir.
# logfile: cada comando executado como root fica em /var/log/sudo.log, com usuário, data e comando.
# visudo -cf: confere a sintaxe do arquivo (um erro nele travaria o sudo para todos).
RUN printf '%s\n' 'Defaults:secadmin logfile=/var/log/sudo.log' 'secadmin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/secadmin \
    && chmod 440 /etc/sudoers.d/secadmin \
    && visudo -cf /etc/sudoers.d/secadmin

# Remove as chaves de host SSH criadas durante a instalação do pacote.
# Motivo: elas ficariam "congeladas" na imagem e seriam iguais para qualquer pessoa que use a imagem.
# O entrypoint gera chaves novas e exclusivas na primeira inicialização (ssh-keygen -A).
RUN rm -f /etc/ssh/ssh_host_*

# Desativa o site padrão do nginx ("Welcome to nginx") para expor apenas o portal configurado por nós.
RUN rm -f /etc/nginx/sites-enabled/default

# Copia as configurações (sshd_config, nginx) para dentro da imagem.
COPY config/ /config/
# Copia os scripts do laboratório (firewall, integridade, GPG, inicialização) para dentro da imagem.
COPY scripts/ /scripts/
# Copia a página do Portal da Transparência (conteúdo estático de exemplo).
COPY portal/ /var/www/portal/

# sed 's/\r$//' -> remove o "\r" do Windows (CRLF) caso algum arquivo tenha sido salvo assim (proteção extra).
# chmod 755     -> scripts executáveis por root, apenas leitura para os demais.
RUN sed -i 's/\r$//' /scripts/*.sh /config/* \
    && chmod 755 /scripts/*.sh

# Processo principal do servidor: prepara tudo e termina iniciando o sshd em primeiro plano.
CMD ["/scripts/entrypoint-servidor.sh"]

# -----------------------------------------------------------------------------
# Estágio "cliente": máquinas de teste (atacante na WAN e host interno na LAN).
# -----------------------------------------------------------------------------
FROM base AS cliente

# Ferramentas de teste:
#   nmap           -> varredura de portas (evidência "antes x depois" do firewall)
#   openssh-client -> tentativas de SSH (root bloqueado, login do admin por chave)
#   curl           -> acesso ao Portal da Transparência (HTTP/HTTPS)
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap openssh-client curl \
    && rm -rf /var/lib/apt/lists/*

# Copia só os scripts que os clientes usam (os scripts do servidor não precisam estar aqui).
COPY scripts/entrypoint-atacante.sh scripts/entrypoint-interno.sh scripts/teste_forca_bruta.sh scripts/teste_dos.sh /scripts/

# Mesmo tratamento: remove CRLF e torna os scripts executáveis.
RUN sed -i 's/\r$//' /scripts/*.sh \
    && chmod 755 /scripts/*.sh

# Comando padrão (cada serviço do docker-compose.yml define o seu próprio entrypoint).
CMD ["sleep", "infinity"]
