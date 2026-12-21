#!/usr/bin/env bash
# Prova do HSM de LAB (missao-100 F-8, card t_5a272f72), rodada NO host do HSM.
#   prova.sh            gera um par RSA-2048 DENTRO do token pelo socket e prova
#   prova.sh --id <hex> so confere uma chave que ja existe (depois de restart)
# A sonda e um conteiner de uso unico que monta SO o volume do socket (nunca o
# tokendir), sem rede, e fala PKCS#11 pela mesma lib cliente do Runner
# (p11-kit-client.so). O PIN vem do pin_file do Runner pelo stdin.
# Cada linha: OK ou FALHA. rc = numero de FALHAs.
set -uo pipefail
AQUI="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
: "${CUSTODIA_SEGREDOS:?}"
PROJ="${HSM_PROJETO:-custodia-hsm}"
LABEL="${HSM_TOKEN_LABEL:-atlas}"
PIN="${HSM_PIN_FILE:-$CUSTODIA_SEGREDOS/runner-hsm/pin}"
FALHAS=0
ok() { echo "OK    $*"; }
falha() { echo "FALHA $*"; FALHAS=$((FALHAS + 1)); }
# sonda <script>: PIN na 1a linha do stdin vira env:UP; P = pkcs11-tool pela lib cliente.
sonda() {
  { head -n1 "$PIN"; echo; } | docker run --rm -i --network none -u "${HSM_UID:-10001}:${HSM_GID:-10001}" \
    -v "${PROJ}-socket:/run/p11" -e P11_KIT_SERVER_ADDRESS=unix:path=/run/p11/p11.sock -e LABEL="$LABEL" \
    --entrypoint bash "${HSM_IMAGEM:-custodia-hsm:f8}" -c 'IFS= read -r UP; export UP
      M="$(ls -d /usr/lib/*-linux-gnu)/pkcs11/p11-kit-client.so"
      P="pkcs11-tool --module $M --token-label $LABEL --login --pin env:UP"
      '"$1"
}
# direto <script>: o mesmo, no conteiner do HSM, sobre o libsofthsm2.so.
direto() {
  { head -n1 "$PIN"; echo; } | docker compose -f "$AQUI/compose.yaml" exec -T -e LABEL="$LABEL" hsm bash -c 'IFS= read -r UP; export UP
      M=/usr/lib/softhsm/libsofthsm2.so
      P="pkcs11-tool --module $M --token-label $LABEL --login --pin env:UP"
      '"$1"
}
acesso() { sonda "\$P --list-objects --type privkey --id $1 2>&1 | sed -n 's/^ *Access: *//p'"; }
spki() { sonda "\$P --read-object --type pubkey --id $1 -o /tmp/p.der >/dev/null 2>&1 && sha256sum /tmp/p.der | cut -c1-64"; }
classifica() { # atributos de uma chave que NAO pode sair do token
  case "$1" in *"never extractable"*) ;; *) return 1 ;; esac
  case "$1" in *", extractable"*|"extractable"*) return 1 ;; esac
  case "$1" in *"always sensitive"*) ;; *) return 1 ;; esac
  case "$1" in *local*) return 0 ;; *) return 1 ;; esac
}

v="$(sonda 'pkcs11-tool --module $M -L 2>&1 | grep -E "token label|serial num" | tr -s " " | tr "\n" " "')"
case "$v" in *"token label : $LABEL"*) ok "P0 sonda alcanca o token pelo socket (sem tokendir montado): $v" ;; *) falha "P0 sonda: $v" ;; esac

ID="${2:-}"
if [ "${1:-}" != "--id" ]; then
  ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
  g="$(sonda "\$P --keypairgen --key-type rsa:2048 --label f8-prova-$ID --id $ID --sensitive --usage-sign 2>&1 | grep -c 'Private Key Object'")"
  [ "$g" = "1" ] && ok "K1 par RSA-2048 gerado DENTRO do token, id=$ID" || falha "K1 geracao: $g"
fi
a="$(acesso "$ID")"
if classifica "$a"; then ok "K2 atributos da chave $ID: $a"; else falha "K2 atributos da chave $ID: ${a:-AUSENTE}"; fi
# Exportar: C_WrapKey e o caminho PKCS#11 para tirar uma chave do token. Pelo
# socket o p11-kit nao repassa mecanismo de wrap simetrico (medido:
# CKR_MECHANISM_INVALID ate para chave extraivel), entao a tentativa roda no
# lado do HSM, DIRETO no libsofthsm2.so com o PIN: nem o operador do HSM tira
# a chave. A recusa so conta se for CKR_KEY_UNEXTRACTABLE.
exporta() { direto "\$P --keygen --key-type AES:32 --label f8-kek --id ee$1 --usage-wrap --extractable >/dev/null 2>&1
  \$P --wrap --mechanism AES-KEY-WRAP-PAD --id ee$1 --application-id $1 --output-file /tmp/w 2>&1 | grep -oE 'CKR_[A-Z_]+|Key wrapped' | head -1
  \$P --delete-object --type secrkey --id ee$1 >/dev/null 2>&1"; }
e="$(exporta "$ID")"
[ "$e" = "CKR_KEY_UNEXTRACTABLE" ] && ok "N1 exportar a chave $ID por C_WrapKey RECUSADO pelo token: $e" || falha "N1 exportar a chave $ID: ${e:-SEM-RESPOSTA}"
if [ "${1:-}" != "--id" ]; then
  # CONTROLE POSITIVO do sensor: chave criada EXTRAIVEL de proposito tem de
  # sair por C_WrapKey e tem de reprovar a classificacao K2. Depois, apagada.
  SAB="5a5b$ID"  # id PKCS#11 em hex: comprimento par
  sonda "\$P --keypairgen --key-type rsa:2048 --label f8-sabota --id $SAB --extractable --usage-sign >/dev/null 2>&1"
  es="$(exporta "$SAB")"; as="$(acesso "$SAB")"
  if [ "$es" = "Key wrapped" ] && ! classifica "$as"; then ok "C1 controle positivo: chave extraivel de proposito SAIU ($es) e K2 a reprova ($as)"
  else falha "C1 controle positivo: export=$es atributos=$as (sensor cego?)"; fi
  sonda "\$P --delete-object --type privkey --id $SAB >/dev/null 2>&1; \$P --delete-object --type pubkey --id $SAB >/dev/null 2>&1"
fi
s="$(spki "$ID")"
[ ${#s} -eq 64 ] && ok "K3 SPKI sha256 da chave $ID: $s" || falha "K3 SPKI: ${s:-AUSENTE}"
r="$(sonda 'UP=pin-errado-de-proposito pkcs11-tool --module $M --token-label $LABEL --login --pin env:UP --list-objects 2>&1 | grep -oE "CKR_[A-Z_]+" | head -1')"
[ "$r" = "CKR_PIN_INCORRECT" ] && ok "N2 PIN errado recusado: $r" || falha "N2 PIN errado: ${r:-ACEITO}"
q="$(docker run --rm --network none -v "${PROJ}-tokens:/t:ro" --entrypoint sh "${HSM_IMAGEM:-custodia-hsm:f8}" -c \
  'printf "%s %s" "$(find /t -type f -name "*.object" | wc -l)" "$(grep -rlI "PRIVATE KEY" /t | wc -l)"' 2>&1)"
case "$q" in *" 0") ok "N3 tokendir: objetos=${q% *}, arquivos com PRIVATE KEY em claro=0" ;; *) falha "N3 tokendir: $q" ;; esac
echo "CHAVE_ID=$ID SPKI=$s"
echo "RESULTADO falhas=$FALHAS"
exit "$FALHAS"
