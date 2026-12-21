#!/usr/bin/env bash
# Prova viva do cofre da custodia (missao-100 F-6, card t_0fd344a7).
#   prova.sh antes    escreve e le com as credenciais do Runner; negativos
#   prova.sh selado   cofre selado recusa leitura (rodar logo apos restart)
#   prova.sh depois   o que `antes` gravou sobreviveu ao restart/recriacao
# Roda de um conteiner CLIENTE separado, que chega ao cofre pelo NOME DNS
# (CUSTODIA_FQDN) com a CA pinada. PROVA_REDE: rede docker do compose (padrao)
# ou `host` no proprio host do cofre, contra a porta publicada.
# Uma linha por medida; nenhum token ou valor gravado aparece na saida.
set -uo pipefail
: "${CUSTODIA_FQDN:?}" "${CUSTODIA_SEGREDOS:?}" "${CUSTODIA_TLS:?}" "${CUSTODIA_TENANT:?}"
PROJ="${CUSTODIA_PROJETO:-custodia}"
REDE="${PROVA_REDE:-${PROJ}-rede}"
IMG='openbao/openbao:2.6.2@sha256:11fd73a2102cda9c55d5d881a8c3210303146a7ec1e8ac76f526e175c6d24641'
T="$CUSTODIA_SEGREDOS/tokens"
EST="$CUSTODIA_SEGREDOS/prova-estado.json"
FALHAS=0
ok()   { echo "OK    $*"; }
erro() { echo "FALHA $*"; FALHAS=$((FALHAS + 1)); }

# cli [ca] <args>: 1a linha do stdin = token (vazia = sem token); o resto segue
# para o `bao`. Conteiner novo a cada chamada: nada de cache de token.
cli() {
  local ca="$CUSTODIA_TLS/ca.crt"
  if [ "${1:-}" = "--ca" ]; then ca="$2"; shift 2; fi
  docker run --rm -i --network "$REDE" -v "$ca:/ca.crt:ro" \
    -e BAO_ADDR="https://${CUSTODIA_FQDN}:8200" -e BAO_CACERT=/ca.crt \
    --entrypoint sh "$IMG" -c 'IFS= read -r BAO_TOKEN; if [ -n "$BAO_TOKEN" ]; then export BAO_TOKEN; else unset BAO_TOKEN; fi; exec bao "$@"' sh "$@" 2>&1
}
tok() { head -n1 "$T/$1.token"; }
# codigo: "Code: N em <caminho>", com o caminho da URL que recusou. Um 403 so
# vale como controle negativo se veio do caminho testado. Na rodada 3 os tokens
# estavam mortos (revogados junto com o root) e `bao kv` tomava 403 ja no
# pre-voo sys/internal/ui/mounts: N3-N5 passavam sem tocar no dado. Com token
# vivo o pre-voo passa (mutante M3 do relatorio), mas esta prova usa caminhos
# crus da API, como o Runner, e confere o caminho de cada recusa.
codigo() { python3 -c 'import re,sys
s = sys.stdin.read()
c = re.search(r"Code: (\d+)", s); u = re.search(r"URL: [A-Z]+ https?://[^/]+/v1/(\S+)", s)
print("Code: %s em %s" % (c.group(1) if c else "-", u.group(1) if u else "-"))'; }
campo() { python3 -c 'import json,sys
try: d = json.load(sys.stdin)
except Exception: print("SEM-JSON"); sys.exit()
for k in sys.argv[1:]: d = d.get(k, {}) if isinstance(d, dict) else {}
print(d)' "$@"; }
sha() { shasum -a 256 | cut -c1-16; }
# espera <id> <descricao> <esperado> <obtido>: um OK/FALHA por medida.
espera() { [ "$4" = "$3" ] && ok "$1 $2: $4" || erro "$1 $2: esperado '$3', obtido '$4'"; }
ca_pki() { printf '\n' | cli read -field=certificate pki/cert/ca | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }
saude() {
  local s; s="$(printf '\n' | cli status -format=json)"
  echo "initialized=$(printf '%s' "$s" | campo initialized) sealed=$(printf '%s' "$s" | campo sealed) version=$(printf '%s' "$s" | campo version) storage=$(printf '%s' "$s" | campo storage_type)"
}
ler_wrap() { # <caminho> -> sha do valor, lendo como o Runner: wrap 120 s + unwrap
  local w; w="$(tok leitura | cli read -wrap-ttl=120s -field=wrapping_token "kv/data/$1")"
  printf '%s\n' "$w" | cli unwrap -format=json | campo data data key | tr -d '\r\n' | sha
}
# Os 4 tokens do Runner vivos, so com a propria politica, e orfaos (sobrevivem
# a revogacao do root). Mostra politica, orfao e TTL restante; nunca o token.
tokens_vivos() {
  local par t p
  for par in leitura:atlas-leitura gravacao:atlas-gravacao emissora:atlas-wrap-issuer pki-byov:atlas-pki-byov; do
    t="$(tok "${par%%:*}" | cli read -format=json auth/token/lookup-self)"
    p="policies=$(printf '%s' "$t" | campo data policies) orphan=$(printf '%s' "$t" | campo data orphan)"
    espera "$1 token ${par%%:*}" "(ttl restante $(printf '%s' "$t" | campo data ttl)s)" "policies=['${par#*:}'] orphan=True" "$p"
  done
}

case "${1:-}" in
antes)
  NONCE="f6-$(openssl rand -hex 4)"; VALOR="$(openssl rand -hex 24)"; ALVO="atlas/${CUSTODIA_TENANT}/${NONCE}"
  s="$(saude)"; case "$s" in *"initialized=True sealed=False"*) ok "P0 alcance por nome ${CUSTODIA_FQDN}:8200, TLS pinado: $s";; *) erro "P0 $s";; esac
  tokens_vivos T1
  r="$({ tok gravacao; printf '{"options":{"cas":0},"data":{"key":"%s"}}\n' "$VALOR"; } | cli write -format=json "kv/data/$ALVO" -)"
  v="$(printf '%s' "$r" | campo data version)"; [ "$v" = "1" ] && ok "P1 gravacao (atlas-gravacao) escreveu kv/data/${ALVO} versao=$v" || erro "P1 gravacao: $(printf '%s' "$r" | codigo)"
  m="$(tok gravacao | cli read -format=json "kv/metadata/$ALVO" | campo data current_version)"
  [ "$m" = "1" ] && ok "P2 metadata current_version=$m (gravacao le metadata, nao o dado)" || erro "P2 metadata: $m"
  h="$(ler_wrap "$ALVO")"; e="$(printf '%s' "$VALOR" | sha)"
  [ "$h" = "$e" ] && ok "P3 leitura (atlas-leitura) wrap 120s + unwrap devolveu o valor gravado (sha256[:16] $h)" || erro "P3 leitura: $h != $e"
  D="kv/data/$ALVO"
  espera N1 "sem token" "Code: 403 em $D" "$(printf '\n' | cli read "$D" | codigo)"
  espera N2 "token inventado" "Code: 403 em $D" "$(printf 's.token-inventado\n' | cli read "$D" | codigo)"
  espera N3 "leitura sem wrap (min_wrapping_ttl na ACL)" "Code: 403 em $D" "$(tok leitura | cli read "$D" | codigo)"
  espera N4 "gravacao lendo o dado" "Code: 403 em $D" "$(tok gravacao | cli read "$D" | codigo)"
  espera N5 "gravacao sobrescrevendo (cas=1)" "Code: 403 em $D" "$({ tok gravacao; echo '{"options":{"cas":1},"data":{"key":"outro"}}'; } | cli write "$D" - | codigo)"
  F="kv/data/atlas/00000000-0000-4000-8000-000000000000/${NONCE}"
  espera N8 "leitura com wrap fora do prefixo do tenant" "Code: 403 em $F" "$(tok leitura | cli read -wrap-ttl=120s "$F" | codigo)"
  OUTRA="$(mktemp -d "${TMPDIR:-/tmp}/ca-errada.XXXXXX")"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=CA errada" \
    -keyout "$OUTRA/k" -out "$OUTRA/ca.crt" >/dev/null 2>&1
  c="$(printf '\n' | cli --ca "$OUTRA/ca.crt" status | grep -oE 'x509: [a-z ]+' | head -1)"; rm -rf "$OUTRA"
  [ -n "$c" ] && ok "N6 CA errada: handshake recusado ($c)" || erro "N6 CA errada: sem erro x509"
  r="$(tok pki-byov | cli write -format=json pki/issue/byov-lab common_name=f6.delinea.lab ttl=1h)"
  p="$(printf '%s' "$r" | campo data serial_number)"
  case "$p" in ??:*) ok "P4 PKI BYOV emitiu f6.delinea.lab serial ${p:0:11}...";; *) erro "P4 PKI: $(printf '%s' "$r" | codigo)";; esac
  espera N7 "PKI recusa nome fora da allowlist" "Code: 400 em pki/issue/byov-lab" "$(tok pki-byov | cli write pki/issue/byov-lab common_name=evil.example.com ttl=1h | codigo)"
  espera N9 "token de leitura emitindo no PKI" "Code: 403 em pki/issue/byov-lab" "$(tok leitura | cli write pki/issue/byov-lab common_name=f6.delinea.lab ttl=1h | codigo)"
  CA="$(ca_pki)"
  python3 -c 'import json,sys; json.dump({"alvo": sys.argv[2], "sha": sys.argv[3], "ca": sys.argv[4]}, open(sys.argv[1], "w"))' "$EST" "$ALVO" "$e" "$CA"
  chmod 600 "$EST"
  ok "P5 estado da prova: alvo=${ALVO} ca_pki_sha256=${CA:0:23}..."
  ;;
selado)
  s="$(saude)"; case "$s" in *"sealed=True"*) ok "S0 apos restart: $s";; *) erro "S0 nao selou: $s";; esac
  A="kv/data/$(campo alvo < "$EST")"
  espera S1 "selado recusa leitura com token valido" "Code: 503 em $A" "$(tok leitura | cli read -wrap-ttl=120s "$A" | codigo)"
  ;;
depois)
  [ -s "$EST" ] || { erro "D0 sem prova-estado.json: rode 'antes' primeiro"; echo "RESULTADO falhas=$FALHAS"; exit 1; }
  ALVO="$(campo alvo < "$EST")"
  s="$(saude)"; case "$s" in *"initialized=True sealed=False"*) ok "D0 $s";; *) erro "D0 $s";; esac
  tokens_vivos DT
  m="$(tok gravacao | cli read -format=json "kv/metadata/$ALVO" | campo data current_version)"
  [ "$m" = "1" ] && ok "D1 kv/data/${ALVO} sobreviveu: current_version=$m" || erro "D1 metadata: $m"
  h="$(ler_wrap "$ALVO")"; [ "$h" = "$(campo sha < "$EST")" ] && ok "D2 valor igual ao de antes (sha256[:16] $h)" || erro "D2 valor: $h"
  CA="$(ca_pki)"; [ "$CA" = "$(campo ca < "$EST")" ] && ok "D3 CA do PKI igual (sha256 ${CA:0:23}...)" || erro "D3 CA do PKI: ${CA:-vazio}"
  ;;
*) sed -n 2,9p "$0"; exit 2 ;;
esac
echo "RESULTADO falhas=$FALHAS"
[ "$FALHAS" -eq 0 ]
