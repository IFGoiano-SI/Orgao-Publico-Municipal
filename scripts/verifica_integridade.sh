#!/usr/bin/env bash
# =============================================================================
# verifica_integridade.sh — Auditoria de integridade com SHA-256 (ENTREGÁVEL OBRIGATÓRIO)
# Grupo 8 — Órgão Público Municipal
#
# Monitora: /etc/passwd, /etc/shadow, as regras SALVAS do iptables (/etc/iptables/rules.v4),
# as regras EM VIGOR no kernel (um invasor pode mudar o firewall sem tocar no arquivo salvo),
# a página do Portal da Transparência (alvo de pichação virtual, o "defacement") e as
# configurações do nginx e do SSH (um invasor pode afrouxar o serviço para manter acesso).
#
# Uso:
#   verifica_integridade.sh init    -> cria a linha de base (baseline) a partir do estado aprovado
#   verifica_integridade.sh check   -> compara o estado atual com a baseline (padrão)
# Alteração AUTORIZADA = o administrador muda o sistema e roda "init" de novo.
# Alteração NÃO autorizada = algo mudou sem nova baseline -> ALERTA vermelho na tela e no log.
# A execução periódica (a cada minuto) é feita pelo cron, configurado no entrypoint do servidor.
# Códigos de saída: 0 = íntegro | 1 = alteração detectada | 2 = erro de uso.
# =============================================================================

# -e: aborta no primeiro erro | -u: erro ao usar variável inexistente | pipefail: erro em qualquer parte de um "|".
set -euo pipefail

# -----------------------------------------------------------------------------
# PARÂMETROS
# -----------------------------------------------------------------------------
# Pasta de trabalho do script (só o root acessa).
DIR="/var/lib/integridade"
# Linha de base: hashes SHA-256 do estado aprovado.
BASELINE="$DIR/baseline.sha256"
# Log de auditoria (todas as verificações ficam registradas com data e hora).
LOG="/var/log/integridade.log"
# Regras salvas pelo firewall.sh.
REGRAS_SALVAS="/etc/iptables/rules.v4"
# "Foto" das regras em vigor no kernel, gerada a cada execução.
REGRAS_ATIVAS="$DIR/regras_ativas.rules"
# Lista dos arquivos monitorados: contas, firewall, página pública do portal e configurações dos serviços expostos.
ALVOS=("/etc/passwd" "/etc/shadow" "$REGRAS_SALVAS" "$REGRAS_ATIVAS"
       "/var/www/portal/index.html" "/etc/nginx/conf.d/portal.conf" "/etc/ssh/sshd_config")
# Código de cor ANSI para o alerta (vermelho em negrito).
VERMELHO=$'\033[1;31m'
# Código de cor ANSI para o OK (verde em negrito).
VERDE=$'\033[1;32m'
# Código que volta o terminal à cor normal.
NORMAL=$'\033[0m'

# -----------------------------------------------------------------------------
# FUNÇÕES AUXILIARES
# -----------------------------------------------------------------------------
# Data e hora no formato do log.
agora() { date '+%Y-%m-%d %H:%M:%S'; }

# Acrescenta uma linha (sem códigos de cor) ao log de auditoria.
registrar() { echo "$(agora) $*" >> "$LOG"; }

# Gera a "foto" das regras em vigor com a MESMA normalização do firewall.sh, para o hash ser estável.
capturar_regras_ativas() {
  # Tabela filter -> remove linhas de comentário (têm data/hora) -> zera contadores [pacotes:bytes].
  iptables-save -t filter | sed -e '/^#/d' -e 's/\[[0-9]*:[0-9]*\]/[0:0]/' > "$REGRAS_ATIVAS"
}

# -----------------------------------------------------------------------------
# PRÉ-REQUISITOS
# -----------------------------------------------------------------------------
# /etc/shadow só pode ser lido pelo root: sem root o hash não pode ser calculado.
if [[ $EUID -ne 0 ]]; then
  # Explica o motivo na saída de erro...
  echo "Execute como root." >&2
  # ...e sai com código de erro de uso.
  exit 2
fi
# Arquivos criados por este script nascem legíveis só pelo root (permissão 600).
umask 077
# Cria a pasta de trabalho com permissão 700 (só root), se ainda não existir.
install -d -m 700 "$DIR"

# -----------------------------------------------------------------------------
# PROGRAMA PRINCIPAL: escolhe a ação pelo 1º argumento (padrão: check)
# -----------------------------------------------------------------------------
case "${1:-check}" in
  # Ação "init": cria a linha de base.
  init)
    # Captura as regras em vigor neste momento (estado aprovado).
    capturar_regras_ativas
    # Calcula o SHA-256 de cada arquivo monitorado e grava na baseline.
    sha256sum "${ALVOS[@]}" > "$BASELINE"
    # Mostra a baseline criada (hash + arquivo).
    cat "$BASELINE"
    # Avisa na tela...
    echo "$(agora) [INIT] Baseline criada em $BASELINE"
    # ...e registra no log de auditoria.
    registrar "[INIT] Baseline criada em $BASELINE"
    ;;
  # Ação "check": compara o estado atual com a linha de base.
  check)
    # Sem baseline não há com o que comparar.
    if [[ ! -f "$BASELINE" ]]; then
      # Explica como resolver...
      echo "$(agora) [ERRO] Baseline inexistente. Rode primeiro: $0 init" >&2
      # ...e sai com código de erro de uso.
      exit 2
    fi
    # Atualiza a "foto" das regras em vigor antes de comparar.
    capturar_regras_ativas
    # sha256sum --check recalcula cada hash e compara com a baseline;
    # --quiet faz listar só os arquivos que FALHARAM ("arquivo: FAILED").
    if DIVERGENCIAS="$(sha256sum --check --quiet "$BASELINE" 2>&1)"; then
      # Todos os hashes conferem: mensagem verde na tela...
      echo "${VERDE}$(agora) [OK] Integridade preservada (contas, firewall, portal, nginx e SSH).${NORMAL}"
      # ...e registro no log.
      registrar "[OK] Integridade preservada."
    else
      # Algum hash mudou: alerta VISUAL (vermelho)...
      echo "${VERMELHO}$(agora) [ALERTA] Alteracao NAO autorizada detectada!${NORMAL}"
      # ...com a lista dos arquivos alterados, também em vermelho.
      echo "${VERMELHO}${DIVERGENCIAS}${NORMAL}"
      # Mesmo alerta no log de auditoria...
      registrar "[ALERTA] Alteracao NAO autorizada detectada!"
      # ...e uma linha de log para cada arquivo divergente.
      while IFS= read -r linha; do registrar "[ALERTA] $linha"; done <<< "$DIVERGENCIAS"
      # Código de saída 1 = alteração detectada (permite automatizar uma reação).
      exit 1
    fi
    ;;
  # Qualquer outro argumento.
  *)
    # Mostra o uso correto...
    echo "Uso: $0 {init|check}" >&2
    # ...e sai com código de erro de uso.
    exit 2
    ;;
esac
