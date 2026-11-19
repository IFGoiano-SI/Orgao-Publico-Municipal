#!/usr/bin/env bash
# =============================================================================
# gpg_demo.sh — Gestão de chaves GPG e troca cifrada de arquivo sensível
# Grupo 8 — Órgão Público Municipal
#
# O que o script demonstra (requisito do Módulo 3):
#   1) GERA um par de chaves para cada administrador da equipe (admin1, admin2, admin3);
#   2) TROCA as chaves públicas entre eles e cada um ASSINA a chave dos colegas (teia de confiança);
#   3) EXPORTA a chave pública do grupo (entregável: entregaveis/chave_publica_grupo8.asc);
#   4) admin1 CIFRA e ASSINA um arquivo de credenciais para o admin2 (confidencialidade + autenticidade);
#   5) admin2 DECIFRA e confere a assinatura;
#   6) um "intruso" sem a chave privada tenta decifrar e FALHA.
#
# DECISÃO DE DESIGN: cada administrador tem o seu próprio chaveiro (GNUPGHOME separado), simulando
# computadores diferentes. Assim fica claro que a chave PRIVADA nunca sai do dono; só a pública é trocada.
# =============================================================================

# -e: aborta no primeiro erro | -u: erro ao usar variável inexistente | pipefail: erro em qualquer parte de um "|".
set -euo pipefail

# -----------------------------------------------------------------------------
# PARÂMETROS
# -----------------------------------------------------------------------------
# Equipe de administradores (os 3 integrantes do grupo).
ADMINS=("admin1" "admin2" "admin3")
# Domínio fictício dos e-mails da prefeitura.
DOMINIO="prefeitura-grupo8.local"
# Senha que protege as chaves privadas: vem da variável SENHA_GPG ou é sorteada a cada execução
# (openssl rand: 24 bytes aleatórios em Base64). Nenhuma senha fica escrita no script.
# LABORATÓRIO: a mesma senha vale para os três chaveiros. Em produção cada administrador tem a sua.
SENHA="${SENHA_GPG:-$(openssl rand -base64 24)}"
# Pasta (dentro do container) onde ficam os chaveiros de cada pessoa.
BASE="/root/gpg_lab"
# Pasta compartilhada com o host: recebe só arquivos públicos (chave pública e arquivo CIFRADO).
SAIDA="/entregaveis"
# Quem envia o arquivo sensível.
REMETENTE="admin1"
# Quem recebe o arquivo sensível.
DESTINATARIO="admin2"

# -----------------------------------------------------------------------------
# FUNÇÕES AUXILIARES
# -----------------------------------------------------------------------------
# Executa o gpg "como" uma pessoa, isto é, usando o chaveiro dela.
gpg_de() {
  # 1º argumento: de quem é o chaveiro.
  local quem="$1"
  # Descarta o 1º argumento; o resto ("$@") são as opções do gpg.
  shift
  # --homedir: chaveiro da pessoa | --batch --yes: sem perguntas (automação) | --quiet: sem mensagens
  # informativas | --pinentry-mode loopback + --passphrase: a senha da chave privada vem do script.
  gpg --homedir "$BASE/$quem" --batch --yes --quiet --pinentry-mode loopback --passphrase "$SENHA" "$@"
}

# Monta o e-mail de um administrador (ex.: admin1 -> admin1@prefeitura-grupo8.local).
email() { echo "$1@$DOMINIO"; }

# Devolve a impressão digital (fingerprint) da chave "$2" vista no chaveiro de "$1".
# A assinatura de chaves exige a impressão digital completa, que é o identificador seguro da chave.
impressao_digital() {
  # --with-colons: saída em campos separados por ":"; a linha "fpr" traz a impressão digital no campo 10.
  gpg --homedir "$BASE/$1" --quiet --with-colons --fingerprint "$2" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}'
}

# Encerra os agentes do gpg (processos que guardam as chaves em memória) de todos os chaveiros.
encerrar_agentes() {
  # Percorre cada pasta de chaveiro existente.
  for dir in "$BASE"/*/; do
    # Pede ao agente daquele chaveiro para encerrar (ignora erro se ele não estiver rodando).
    gpgconf --homedir "$dir" --kill gpg-agent 2>/dev/null || true
  done
}

# -----------------------------------------------------------------------------
# 0) AMBIENTE LIMPO (o script pode ser executado várias vezes)
# -----------------------------------------------------------------------------
# Para agentes de uma execução anterior antes de apagar as pastas.
encerrar_agentes
# Apaga os chaveiros antigos do laboratório.
rm -rf "$BASE"
# Recria a pasta base com permissão 700 (o gpg exige que só o dono acesse).
install -d -m 700 "$BASE"
# Garante que a pasta de entregáveis existe.
install -d "$SAIDA"

# -----------------------------------------------------------------------------
# 1) GERAÇÃO DOS PARES DE CHAVES (um por administrador)
# -----------------------------------------------------------------------------
# Título da etapa na tela.
echo "== 1) Gerando um par de chaves para cada administrador =="
# Repete para cada administrador da equipe.
for adm in "${ADMINS[@]}"; do
  # Chaveiro próprio do administrador, acessível só por ele (700).
  install -d -m 700 "$BASE/$adm"
  # "default default" = algoritmos padrão do GnuPG 2.4 (Ed25519 para assinar + Cv25519 para cifrar).
  # "1y" = validade de 1 ano: chave esquecida ou vazada deixa de valer sozinha (boa prática).
  gpg_de "$adm" --quick-generate-key "Administrador $adm - Prefeitura Grupo 8 <$(email "$adm")>" default default 1y
  # Exporta a chave PÚBLICA do administrador (é o que ele entrega aos colegas).
  gpg_de "$adm" --armor --export "$(email "$adm")" > "$BASE/$adm.pub.asc"
  # Confirma na tela.
  echo "   chave criada: $(email "$adm")"
done

# -----------------------------------------------------------------------------
# 2) TROCA DAS CHAVES PÚBLICAS E ASSINATURA CRUZADA (teia de confiança)
# -----------------------------------------------------------------------------
# Título da etapa na tela.
echo "== 2) Trocando chaves publicas e assinando as chaves dos colegas =="
# Para cada administrador...
for adm in "${ADMINS[@]}"; do
  # ...e para cada colega dele...
  for colega in "${ADMINS[@]}"; do
    # Ninguém assina a própria chave aqui (ela já é "autoassinada" na criação).
    if [[ "$adm" == "$colega" ]]; then continue; fi
    # O administrador importa a chave pública recebida do colega (2>/dev/null esconde o aviso "imported").
    gpg_de "$adm" --import "$BASE/$colega.pub.asc" 2>/dev/null
    # Depois de conferir a impressão digital com o colega, assina a chave dele.
    # Efeito prático: a chave do colega passa a ser VÁLIDA e pode receber arquivos cifrados sem avisos.
    # (> /dev/null só esconde o resumo da chave que o gpg imprime; erros continuam aparecendo)
    gpg_de "$adm" --quick-sign-key "$(impressao_digital "$adm" "$(email "$colega")")" > /dev/null
    # Confirma na tela.
    echo "   $adm assinou a chave de $colega"
  done
done

# -----------------------------------------------------------------------------
# 3) EXPORTAÇÃO DA CHAVE PÚBLICA DO GRUPO (ENTREGÁVEL)
# -----------------------------------------------------------------------------
# Título da etapa na tela.
echo "== 3) Exportando a chave publica do grupo =="
# Chaveiro "grupo": junta as chaves públicas de todos com TODAS as assinaturas cruzadas.
install -d -m 700 "$BASE/grupo"
# Para cada administrador...
for adm in "${ADMINS[@]}"; do
  # ...exporta as chaves públicas que ele tem (com as assinaturas que fez) para o chaveiro do grupo.
  gpg_de "$adm" --armor --export | gpg_de grupo --import 2>/dev/null
done
# Gera o arquivo entregável em formato texto (ASCII armor).
gpg_de grupo --armor --export > "$SAIDA/chave_publica_grupo8.asc"
# Confirma na tela.
echo "   arquivo gerado: entregaveis/chave_publica_grupo8.asc"
# Evidência das assinaturas: cada chave aparece assinada ("sig!") pelos outros dois administradores.
gpg_de grupo --check-sigs 2>/dev/null

# -----------------------------------------------------------------------------
# 4) admin1 CIFRA E ASSINA O ARQUIVO SENSÍVEL PARA O admin2
# -----------------------------------------------------------------------------
# Título da etapa na tela.
echo "== 4) $REMETENTE cifra e assina o arquivo de credenciais para $DESTINATARIO =="
# Cria o arquivo de configuração sensível: endereço e credenciais do banco do portal + token de API do e-SIC.
# A senha do banco e o token são SORTEADOS agora (openssl rand): o segredo só existe dentro do arquivo cifrado.
# O texto até "EOF" vai para o arquivo. Sem aspas no EOF, os comandos $(...) dentro do texto são executados.
cat > "$BASE/credenciais.env" <<EOF
# Configuracao do Portal da Transparencia - gerada em $(date -u '+%Y-%m-%d %H:%M UTC')
DB_HOST=10.88.1.20
DB_USUARIO=portal_transparencia
DB_SENHA=$(openssl rand -base64 18)
API_TOKEN_ESIC=tok_esic_$(openssl rand -hex 16)
EOF
# --encrypt --recipient: só o DESTINATÁRIO (dono da chave privada) consegue abrir -> CONFIDENCIALIDADE.
# --sign: o remetente assina com a chave privada dele -> AUTENTICIDADE e INTEGRIDADE.
# --armor: saída em texto (.asc), fácil de enviar por e-mail ou SCP.
gpg_de "$REMETENTE" --armor --sign --encrypt --recipient "$(email "$DESTINATARIO")" \
       --output "$SAIDA/credenciais.env.asc" "$BASE/credenciais.env"
# O remetente apaga o original em texto claro de forma segura (sobrescreve antes de apagar).
shred -u "$BASE/credenciais.env"
# Avisa onde ficou o arquivo cifrado.
echo "   arquivo cifrado: entregaveis/credenciais.env.asc (inicio do conteudo, ilegivel):"
# Mostra que o conteúdo cifrado não revela nada.
head -n 4 "$SAIDA/credenciais.env.asc"

# -----------------------------------------------------------------------------
# 5) admin2 DECIFRA E VERIFICA A ASSINATURA
# -----------------------------------------------------------------------------
# Título da etapa na tela.
echo "== 5) $DESTINATARIO decifra o arquivo e confere a assinatura de $REMETENTE =="
# Saída esperada: o conteúdo original + "Good signature from Administrador admin1".
gpg_de "$DESTINATARIO" --decrypt "$SAIDA/credenciais.env.asc"

# -----------------------------------------------------------------------------
# 6) INTRUSO TENTA DECIFRAR (deve falhar)
# -----------------------------------------------------------------------------
# Título da etapa na tela.
echo "== 6) Intruso (sem a chave privada do destinatario) tenta decifrar =="
# Chaveiro vazio: representa quem interceptou o arquivo no caminho.
install -d -m 700 "$BASE/intruso"
# Tenta decifrar guardando a saída; o "if" testa se o gpg conseguiu.
if resultado="$(gpg --homedir "$BASE/intruso" --batch --decrypt "$SAIDA/credenciais.env.asc" 2>&1)"; then
  # Se isto acontecer, a cifragem falhou: avisa...
  echo "FALHA: o intruso conseguiu decifrar!"
  # ...e termina com erro.
  exit 1
else
  # Mostra a mensagem de erro do gpg ("No secret key") como evidência.
  echo "$resultado" | tail -n 1
  # Conclusão do teste.
  echo "   OK: o intruso NAO consegue ler as credenciais."
fi

# -----------------------------------------------------------------------------
# FIM
# -----------------------------------------------------------------------------
# Encerra os agentes do gpg (não ficam processos guardando chaves em memória).
encerrar_agentes
# Fim da demonstração.
echo "== Demonstracao GPG concluida =="
