#!/usr/bin/env bash
# =============================================================================
# entrypoint-atacante.sh — Inicialização do atacante (simula a internet / um invasor na WAN)
# =============================================================================

# -e: aborta no primeiro erro | -u: erro ao usar variável inexistente | pipefail: erro em qualquer parte de um "|".
set -euo pipefail

# Rota estática para a LAN passando pelo servidor (firewall). Pior caso: o atacante conhece a rede interna
# e tenta alcançá-la; com isso todo pacote dele para 10.88.1.0/24 é obrigado a passar pela cadeia FORWARD.
ip route replace 10.88.1.0/24 via 10.88.0.10

# Mensagem no log do container.
echo "[atacante] Pronto. Ferramentas: nmap, ssh, curl. Rota para a LAN via 10.88.0.10."

# Mantém o container ligado aguardando os comandos dos testes ("docker compose exec atacante ...").
exec sleep infinity
