#!/usr/bin/env bash
# =============================================================================
# firewall.sh — Firewall perimetral com iptables (ENTREGÁVEL OBRIGATÓRIO)
# Grupo 8 — Órgão Público Municipal (Portal da Transparência / atendimento ao cidadão)
#
# Roda DENTRO do container "servidor", que tem duas interfaces: WAN (10.88.0.10) e LAN (10.88.1.10).
# Política padrão DROP em INPUT e FORWARD: tudo que não for liberado abaixo é descartado em silêncio.
#
# Uso:
#   firewall.sh iniciar   -> aplica as regras e salva em /etc/iptables/rules.v4 (padrão)
#   firewall.sh parar     -> libera tudo (SÓ para gerar a evidência "Nmap ANTES do firewall")
#   firewall.sh status    -> lista as regras com contadores de pacotes (evidência de bloqueio)
#
# DECISÃO DE DESIGN (rate-limiting): o limite é POR IP DE ORIGEM (módulo "hashlimit").
# Cada endereço tem o próprio "balde" de fichas: quem abre conexões demais esgota só o próprio
# balde e os demais cidadãos continuam sendo atendidos.
# Se o kernel não tiver o "hashlimit" (ex.: Docker Desktop antigo no WSL2), o script avisa e usa
# o módulo "limit", com uma regra por interface (um ataque pela WAN não esgota o balde da LAN).
# =============================================================================

# -e: aborta no primeiro erro | -u: erro ao usar variável inexistente | pipefail: erro em qualquer parte de um "|".
set -euo pipefail

# -----------------------------------------------------------------------------
# 1) PARÂMETROS DO GRUPO 8
# -----------------------------------------------------------------------------
# IP estático do servidor na WAN (rede externa / internet).
WAN_IP="10.88.0.10"
# IP estático do servidor na LAN (rede interna da prefeitura).
LAN_IP="10.88.1.10"
# Faixa da LAN: só endereços desta faixa podem sair da LAN para a WAN (anti-spoofing).
LAN_REDE="10.88.1.0/24"
# Porta do SSH endurecido (a mesma do config/sshd_config).
SSH_PORTA="2222"
# Portas do Portal da Transparência: 80 só redireciona para 443 (HTTPS).
PORTAS_PORTAL="80,443"
# Portas TCP que a LAN pode usar para sair: DNS (53) e web (80/443) para consultas e atualizações.
LAN_SAIDA_TCP="53,80,443"
# Portas UDP que a LAN pode usar para sair: DNS (53).
LAN_SAIDA_UDP="53"
# Arquivo das regras SALVAS (mesmo caminho do pacote iptables-persistent no Ubuntu).
REGRAS_SALVAS="/etc/iptables/rules.v4"

# -----------------------------------------------------------------------------
# FUNÇÕES AUXILIARES
# -----------------------------------------------------------------------------

# Devolve o nome da interface (eth0, eth1...) que possui o IP informado.
# Motivo: no Docker a ordem eth0/eth1 pode variar; o IP estático é o dado confiável.
interface_do_ip() {
  # "ip -o -4 addr show" lista uma interface IPv4 por linha; $2 = nome, $4 = IP/máscara.
  ip -o -4 addr show | awk -v ip="$1" 'index($4, ip "/") == 1 {print $2; exit}'
}

# Testa se o kernel tem o módulo "hashlimit" (limite por IP de origem).
# Cria uma cadeia temporária, tenta pôr nela uma regra com hashlimit e apaga tudo em seguida.
suporta_hashlimit() {
  # Cadeia de teste (some no fim da função e não aparece nas regras salvas).
  iptables -N TESTE_HASHLIMIT 2>/dev/null || iptables -F TESTE_HASHLIMIT
  # Resultado do teste: começa como 1 (não tem o módulo).
  local ok=1
  # Se o kernel aceitar a regra com hashlimit, o resultado vira 0 (tem o módulo).
  if iptables -A TESTE_HASHLIMIT -m hashlimit --hashlimit-name teste --hashlimit-mode srcip \
              --hashlimit-upto 1/sec -j RETURN 2>/dev/null; then
    ok=0
  fi
  # Remove a regra de teste.
  iptables -F TESTE_HASHLIMIT
  # Remove a cadeia de teste.
  iptables -X TESTE_HASHLIMIT
  # Devolve 0 (tem hashlimit) ou 1 (não tem).
  return "$ok"
}

# Monta o trecho de limite de taxa de uma regra, conforme o modo escolhido em "iniciar".
#   $1 = nome do balde (só usado no modo por IP) | $2 = taxa (ex.: 3/min) | $3 = rajada
limite_de_taxa() {
  if [[ "$MODO_LIMITE" == "por_ip" ]]; then
    # Um balde POR IP de origem: --hashlimit-upto aceita até a taxa e, acima dela, a regra não casa.
    # --hashlimit-htable-expire 60000: um IP sem tráfego há 60 s sai da tabela (memória controlada).
    echo "-m hashlimit --hashlimit-name $1 --hashlimit-mode srcip --hashlimit-upto $2 --hashlimit-burst $3 --hashlimit-htable-expire 60000"
  else
    # Reserva: um balde único para todos os IPs que chegam pela interface da regra.
    echo "-m limit --limit $2 --limit-burst $3"
  fi
}

# Grava as regras em vigor no arquivo de regras salvas, de forma DETERMINÍSTICA.
# O iptables-save escreve data/hora (linhas "#") e contadores de pacotes ([pacotes:bytes]),
# que mudam o tempo todo. Removendo os dois, as mesmas regras geram sempre o mesmo arquivo
# e o mesmo hash SHA-256 (sem isso o verifica_integridade.sh daria alarme falso).
salvar_regras() {
  # Cria a pasta /etc/iptables se ainda não existir.
  mkdir -p "$(dirname "$REGRAS_SALVAS")"
  # Salva só a tabela filter (a do firewall); apaga comentários e zera os contadores.
  iptables-save -t filter | sed -e '/^#/d' -e 's/\[[0-9]*:[0-9]*\]/[0:0]/' > "$REGRAS_SALVAS"
  # Só o root lê/escreve o arquivo de regras.
  chmod 600 "$REGRAS_SALVAS"
}

# -----------------------------------------------------------------------------
# AÇÃO "iniciar": aplica o firewall
# -----------------------------------------------------------------------------
iniciar() {
  # Permite forçar as interfaces por variável de ambiente (ex.: em outra máquina); senão, descobre pelo IP.
  # Interface externa (a que tem o IP 10.88.0.10).
  WAN_IF="${WAN_IF:-$(interface_do_ip "$WAN_IP")}"
  # Interface interna (a que tem o IP 10.88.1.10).
  LAN_IF="${LAN_IF:-$(interface_do_ip "$LAN_IP")}"
  # Sem as duas interfaces não dá para montar regras corretas: aborta em vez de aplicar algo errado.
  if [[ -z "$WAN_IF" || -z "$LAN_IF" ]]; then
    # Mensagem de erro na saída de erro (stderr).
    echo "[firewall] ERRO: interfaces nao encontradas (WAN=$WAN_IP LAN=$LAN_IP)." >&2
    # Código 1 = falha; as regras anteriores continuam valendo.
    exit 1
  fi
  # Mostra no log quais interfaces foram usadas.
  echo "[firewall] WAN=$WAN_IF ($WAN_IP)  LAN=$LAN_IF ($LAN_IP)"
  # Escolhe o modo do rate-limiting: por IP (preferido) ou por interface (reserva).
  if suporta_hashlimit; then
    # Kernel com hashlimit: cada IP de origem tem o próprio limite.
    MODO_LIMITE="por_ip"
    echo "[firewall] Rate-limiting POR IP de origem (hashlimit)."
  else
    # Kernel sem hashlimit: limite compartilhado por interface (ver DECISÃO DE DESIGN no topo).
    MODO_LIMITE="por_interface"
    echo "[firewall] AVISO: kernel sem hashlimit, rate-limiting POR INTERFACE (limite compartilhado)." >&2
  fi

  # ---------------------------------------------------------------------------
  # 2) POLÍTICA PADRÃO DROP + LIMPEZA
  # ---------------------------------------------------------------------------
  # A política DROP vem ANTES da limpeza ("fail-closed"): não existe nenhum instante com tudo liberado.
  # Entrada no próprio servidor: o que não for liberado é descartado.
  iptables -P INPUT DROP
  # Tráfego que atravessa o servidor (WAN <-> LAN): o que não for liberado é descartado.
  iptables -P FORWARD DROP
  # Saída do próprio servidor: liberada (o requisito pede DROP em INPUT e FORWARD; respostas e atualizações saem).
  iptables -P OUTPUT ACCEPT
  # Apaga as regras antigas da tabela filter (o script pode ser executado várias vezes sem duplicar regras).
  iptables -F
  # Apaga cadeias personalizadas antigas.
  iptables -X
  # Zera os contadores de pacotes/bytes (evidências começam do zero).
  iptables -Z
  # OBS.: NÃO limpamos a tabela "nat": nela o Docker mantém as regras do DNS interno do container
  # e este firewall não usa NAT (o roteamento é direto entre as faixas 10.88.0.0/24 e 10.88.1.0/24).

  # ---------------------------------------------------------------------------
  # 3) HIGIENE BÁSICA
  # ---------------------------------------------------------------------------
  # Loopback (127.0.0.1): comunicação interna do próprio servidor, sempre permitida.
  iptables -A INPUT -i lo -j ACCEPT

  # ---------------------------------------------------------------------------
  # 4) PROTEÇÃO CONTRA VARREDURA DE PORTAS (port scanning)
  # Ficam antes de tudo para que os contadores mostrem cada tipo de varredura bloqueada.
  # ---------------------------------------------------------------------------
  # NULL scan (nmap -sN): pacote TCP sem nenhuma flag.
  iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP
  # XMAS "total": todas as flags ligadas ao mesmo tempo.
  iptables -A INPUT -p tcp --tcp-flags ALL ALL -j DROP
  # XMAS scan do nmap (-sX): FIN + PSH + URG.
  iptables -A INPUT -p tcp --tcp-flags ALL FIN,PSH,URG -j DROP
  # SYN + FIN juntos: combinação impossível em tráfego legítimo (usada para enganar firewalls).
  iptables -A INPUT -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
  # SYN + RST juntos: outra combinação impossível.
  iptables -A INPUT -p tcp --tcp-flags SYN,RST SYN,RST -j DROP
  # Pacote que o conntrack considera INVÁLIDO (não pertence a nenhuma conexão coerente).
  iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
  # Conexão NOVA tem que começar com SYN: bloqueia FIN scan, ACK scan, Maimon e Window scan.
  iptables -A INPUT -p tcp ! --syn -m conntrack --ctstate NEW -j DROP

  # ---------------------------------------------------------------------------
  # 5) ICMP (ping) LIMITADO
  # Fica ANTES da regra ESTABLISHED de propósito: o conntrack trata todos os pings de um mesmo
  # processo como uma única "conexão". Se o limite viesse depois, só o 1º ping seria contado e
  # um flood de ping (ping -f) passaria inteiro pela regra ESTABLISHED (testado no laboratório).
  # ---------------------------------------------------------------------------
  # Aceita até 1 ping/s (rajada inicial de 4): diagnóstico funciona, flood de ping não.
  iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s --limit-burst 4 -j ACCEPT
  # O que passar do limite é descartado.
  iptables -A INPUT -p icmp --icmp-type echo-request -j DROP

  # ---------------------------------------------------------------------------
  # 6) CONEXÕES JÁ ESTABELECIDAS
  # ---------------------------------------------------------------------------
  # Pacotes de conexões já aceitas (ESTABLISHED) e relacionados a elas (RELATED, ex.: ICMP de erro).
  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

  # ---------------------------------------------------------------------------
  # 7) SSH (porta 2222) COM RATE-LIMITING contra força bruta
  # Rajada de 5 conexões novas; depois, no máximo 3 por minuto (1 a cada 20 s).
  # O excesso não casa com nenhuma regra e cai na política DROP.
  # ---------------------------------------------------------------------------
  # SSH vindo da WAN: baldes "ssh_wan" (um por IP no modo por_ip).
  # $(limite_de_taxa ...) fica sem aspas de propósito: o texto devolvido vira várias opções do iptables.
  iptables -A INPUT -i "$WAN_IF" -p tcp --dport "$SSH_PORTA" -m conntrack --ctstate NEW \
           $(limite_de_taxa ssh_wan 3/min 5) -j ACCEPT
  # SSH vindo da LAN: baldes separados (o administrador interno continua entrando durante um ataque externo).
  iptables -A INPUT -i "$LAN_IF" -p tcp --dport "$SSH_PORTA" -m conntrack --ctstate NEW \
           $(limite_de_taxa ssh_lan 3/min 5) -j ACCEPT

  # ---------------------------------------------------------------------------
  # 8) PORTAL DA TRANSPARÊNCIA (80/443) COM RATE-LIMITING contra DoS
  # Até 50 conexões novas/s (rajada de 100) por IP de origem (ou por interface, no modo reserva).
  # Um navegador abre poucas conexões por página, então o cidadão comum nunca chega perto do limite.
  # ---------------------------------------------------------------------------
  # Cidadãos acessando pela WAN.
  iptables -A INPUT -i "$WAN_IF" -p tcp -m multiport --dports "$PORTAS_PORTAL" -m conntrack --ctstate NEW \
           $(limite_de_taxa portal_wan 50/sec 100) -j ACCEPT
  # Servidores públicos acessando pela LAN (baldes separados: um DoS externo não derruba o acesso interno).
  iptables -A INPUT -i "$LAN_IF" -p tcp -m multiport --dports "$PORTAS_PORTAL" -m conntrack --ctstate NEW \
           $(limite_de_taxa portal_lan 50/sec 100) -j ACCEPT

  # ---------------------------------------------------------------------------
  # 9) ROTEAMENTO CONTROLADO (FORWARD) entre WAN e LAN
  # ---------------------------------------------------------------------------
  # Descarta pacotes inválidos que tentem atravessar o firewall.
  iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP
  # Deixa voltar as respostas das conexões que a LAN abriu.
  iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # LAN -> WAN em TCP só nas portas 53/80/443 e só com IP de origem da própria LAN.
  iptables -A FORWARD -i "$LAN_IF" -o "$WAN_IF" -s "$LAN_REDE" -p tcp -m multiport --dports "$LAN_SAIDA_TCP" \
           -m conntrack --ctstate NEW -j ACCEPT
  # LAN -> WAN em UDP só na porta 53 (DNS).
  iptables -A FORWARD -i "$LAN_IF" -o "$WAN_IF" -s "$LAN_REDE" -p udp -m multiport --dports "$LAN_SAIDA_UDP" \
           -m conntrack --ctstate NEW -j ACCEPT
  # WAN -> LAN: NENHUMA regra de liberação. A política DROP impede que a internet alcance os hosts
  # internos (ex.: RDP 3389 e SMB 445, portas de entrada típicas de ransomware).

  # ---------------------------------------------------------------------------
  # 10) LOG DO QUE SERÁ DESCARTADO (auditoria)
  # Só chega aqui o que não foi aceito acima; logo depois a política DROP descarta o pacote.
  # Limite de 5 registros/min para o próprio log não virar alvo de DoS.
  # Obs.: no Docker o kernel não exibe o LOG de dentro de containers; a evidência de bloqueio são os
  # contadores ("firewall.sh status"). Numa VM Ubuntu estas linhas vão para /var/log/kern.log.
  # ---------------------------------------------------------------------------
  # Registra pacotes descartados na entrada do servidor.
  iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix "[FW-INPUT-DROP] "
  # Registra pacotes descartados no roteamento WAN <-> LAN.
  iptables -A FORWARD -m limit --limit 5/min -j LOG --log-prefix "[FW-FORWARD-DROP] "

  # ---------------------------------------------------------------------------
  # 11) SALVA AS REGRAS (arquivo monitorado pelo verifica_integridade.sh)
  # ---------------------------------------------------------------------------
  salvar_regras
  # Confirma a aplicação e o arquivo gerado.
  echo "[firewall] Regras aplicadas e salvas em $REGRAS_SALVAS"
}

# -----------------------------------------------------------------------------
# AÇÃO "parar": libera tudo (somente para a evidência "ANTES do firewall")
# -----------------------------------------------------------------------------
parar() {
  # Entrada no servidor: tudo aceito.
  iptables -P INPUT ACCEPT
  # Roteamento WAN <-> LAN: tudo aceito (a LAN fica exposta, que é o "antes" a ser mostrado).
  iptables -P FORWARD ACCEPT
  # Saída do servidor: tudo aceito.
  iptables -P OUTPUT ACCEPT
  # Remove todas as regras da tabela filter.
  iptables -F
  # Remove as cadeias personalizadas.
  iptables -X
  # Zera os contadores.
  iptables -Z
  # NÃO chama salvar_regras: o arquivo salvo continua com a configuração aprovada, então o
  # verifica_integridade.sh vai ACUSAR que as regras em vigor mudaram (comportamento correto).
  echo "[firewall] PARADO: tudo liberado. Use apenas para a evidencia 'antes' e rode 'firewall.sh iniciar' em seguida."
}

# -----------------------------------------------------------------------------
# AÇÃO "status": mostra as regras com contadores (quantos pacotes cada regra pegou)
# -----------------------------------------------------------------------------
status() {
  # -L lista, -n não resolve nomes (mais rápido), -v mostra contadores, --line-numbers numera as regras.
  iptables -L -n -v --line-numbers
}

# -----------------------------------------------------------------------------
# PROGRAMA PRINCIPAL: escolhe a ação pelo 1º argumento (padrão: iniciar)
# -----------------------------------------------------------------------------
case "${1:-iniciar}" in
  iniciar) iniciar ;;
  parar)   parar ;;
  status)  status ;;
  # Qualquer outro argumento: mostra o uso correto e sai com erro.
  *) echo "Uso: $0 [iniciar|parar|status]" >&2; exit 2 ;;
esac
