#!/usr/bin/env bash
# =============================================================================
# teste_forca_bruta.sh — Simula força bruta no SSH como root (roda no container ATACANTE)
#
# Evidências geradas de uma só vez:
#   - o sshd NEGA o login do root (PermitRootLogin no + AllowUsers secadmin + somente chave);
#   - depois da rajada permitida, o firewall DESCARTA as conexões novas (rate-limiting).
# Uso: /scripts/teste_forca_bruta.sh [IP_ALVO]   (padrão: 10.88.0.10, IP do servidor na WAN)
# =============================================================================

# Sem "-e" de propósito: as falhas de conexão são o resultado esperado e não devem parar o teste.
set -uo pipefail

# IP alvo (1º argumento ou o IP WAN do servidor).
ALVO="${1:-10.88.0.10}"
# Porta SSH customizada do servidor.
PORTA="2222"
# Número de tentativas seguidas (maior que a rajada de 5 liberada pelo firewall).
TENTATIVAS=8

# Descreve o teste na tela.
echo "Forca bruta simulada: $TENTATIVAS tentativas seguidas de SSH como root em $ALVO:$PORTA"
# Repete a tentativa de login N vezes, sem pausa (como um robô de força bruta).
for i in $(seq 1 "$TENTATIVAS"); do
  # BatchMode=yes: nunca pede senha | ConnectTimeout=3: desiste em 3 s se não houver resposta
  # StrictHostKeyChecking/UserKnownHostsFile: não grava a chave do servidor | LogLevel=ERROR: sem avisos extras.
  saida="$(ssh -p "$PORTA" -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no \
              -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "root@$ALVO" true 2>&1)"
  # Remove o "\r" (retorno de carro) que o ssh deixa no fim da mensagem, para a linha sair limpa.
  saida="${saida//$'\r'/}"
  # "Permission denied" = a conexão chegou ao sshd.
  if grep -q "Permission denied" <<< "$saida"; then
    # Chegou ao sshd e foi recusado: o root não entra.
    echo "tentativa $i: conexao aceita pelo firewall -> login de root NEGADO pelo sshd ($saida)"
  # "timed out" = nenhuma resposta do servidor.
  elif grep -q "timed out" <<< "$saida"; then
    # Nenhuma resposta: o pacote foi descartado pelo firewall (limite de conexões novas atingido).
    echo "tentativa $i: BLOQUEADA pelo firewall (rate-limit: pacote descartado, sem resposta)"
  else
    # Qualquer outro resultado é mostrado como veio.
    echo "tentativa $i: $saida"
  fi
done
