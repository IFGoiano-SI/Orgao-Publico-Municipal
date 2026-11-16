#!/usr/bin/env bash
# =============================================================================
# entrypoint-interno.sh — Inicialização da estação do administrador (host protegido na LAN)
# =============================================================================

# -e: aborta no primeiro erro | -u: erro ao usar variável inexistente | pipefail: erro em qualquer parte de um "|".
set -euo pipefail

# Rota padrão pelo servidor: TODO tráfego que sai da LAN atravessa o firewall (cadeia FORWARD).
# Sem isto o container usaria o gateway do Docker (10.88.1.1) e "pularia" o firewall.
ip route replace default via 10.88.1.10

# Pasta das chaves SSH do administrador, acessível só por ele (700).
install -d -m 700 /root/.ssh

# Gera o par de chaves do administrador só se ainda não existir (reiniciar o container mantém a chave).
if [[ ! -f /root/.ssh/id_ed25519 ]]; then
  # -q: silencioso | -t ed25519: algoritmo moderno, chave curta e forte | -N "": sem senha (LABORATÓRIO,
  # para os testes automáticos; em produção use senha + ssh-agent) | -C: comentário que identifica a chave.
  ssh-keygen -q -t ed25519 -N "" -C "secadmin@estacao-admin" -f /root/.ssh/id_ed25519
fi

# Pasta do volume compartilhado: só o dono (root) escreve; o sshd recusa chaves em pastas graváveis por outros.
chmod 755 /publicar_chave
# Publica SOMENTE a chave pública; no servidor este arquivo vira /home/secadmin/.ssh/authorized_keys.
# A chave privada nunca sai desta estação.
install -m 644 /root/.ssh/id_ed25519.pub /publicar_chave/authorized_keys

# Mensagem no log do container.
echo "[interno] Estacao do administrador pronta. Rota padrao via 10.88.1.10. Chave publica publicada."

# Mantém o container ligado aguardando os comandos dos testes.
exec sleep infinity
