#!/usr/bin/env bash
# =============================================================================
# teste_dos.sh — Simula um DoS no Portal da Transparência (roda no container ATACANTE)
#
# Abre muitas conexões TCP SIMULTÂNEAS na porta 80 do servidor e conta quantas o firewall aceitou
# e quantas descartou. Esperado: ~100 (rajada) + ~50 por segundo aceitas; o resto descartado.
# Durante o teste, um acesso de outro IP continua funcionando (o limite é separado para cada IP de origem).
# Uso: /scripts/teste_dos.sh [QUANTIDADE] [IP_ALVO]   (padrão: 400 conexões em 10.88.0.10)
# =============================================================================

# Sem "-e" de propósito: conexões descartadas são o resultado esperado.
set -uo pipefail

# Quantidade de conexões simultâneas (1º argumento; padrão 400, acima da rajada de 100 do firewall).
QUANTIDADE="${1:-400}"
# IP alvo (2º argumento; padrão: IP WAN do servidor).
ALVO="${2:-10.88.0.10}"

# Descreve o teste na tela.
echo "DoS simulado: $QUANTIDADE conexoes simultaneas em $ALVO:80"
# Dispara todas as conexões em paralelo ("&" no fim de cada bloco); "_" = contador que não é usado.
for _ in $(seq 1 "$QUANTIDADE"); do
  # /dev/tcp do bash abre uma conexão TCP; timeout 2 desiste se o SYN for descartado (sem resposta).
  ( if timeout 2 bash -c "</dev/tcp/$ALVO/80" 2>/dev/null; then echo "aceitas"; else echo "descartadas"; fi ) &
# sort | uniq -c conta quantas linhas "aceitas" e "descartadas" foram impressas.
done | sort | uniq -c
# Aguarda todas as conexões em segundo plano terminarem.
wait
