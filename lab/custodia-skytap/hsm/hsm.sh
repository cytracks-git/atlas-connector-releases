#!/usr/bin/env bash
# Receita do HSM de LAB da custodia (missao-100 F-8, card t_5a272f72).
# Uso (no host do HSM, lin-svr01, com as variaveis do README exportadas):
#   hsm.sh imagens        constroi custodia-hsm e custodia-hsm-cliente
#   hsm.sh init           gera SO-PIN e PIN (host, 0600), inicializa o token `atlas`
#   hsm.sh subir          sobe o p11-kit server sobre o SoftHSMv2
#   hsm.sh pin-cofre      grava SO-PIN e PIN no OpenBao (KV v2, cas=0), confere
#                         por hash e apaga as copias locais: o cofre vira a fonte
#   hsm.sh pin-runner     materializa o PIN do cofre no pin_file 0600 do Runner
#                         (os dois usam tokens/hsm-pin.token do cofre.sh configurar)
#   hsm.sh configurar-runner   escreve runner-hsm.json (perfil p11-kit)
#   hsm.sh binario <arquivo> <release.json> <linux_amd64|linux_arm64>
#   hsm.sh destruir --sim-apagar-o-hsm   apaga conteineres e volumes POR NOME
# Nenhum PIN vai para argv, env do `docker`, stdout ou repositorio: entra pelo
# stdin do conteiner e vira `env:VAR` do pkcs11-tool, so dentro dele.
set -euo pipefail
AQUI="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
: "${CUSTODIA_SEGREDOS:?diretorio do host fora do repo}"
PROJ="${HSM_PROJETO:-custodia-hsm}"
HUID="${HSM_UID:-10001}"
LABEL="${HSM_TOKEN_LABEL:-atlas}"
CURL_IMG='curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69'
dc() { docker compose -f "$AQUI/compose.yaml" "$@"; }
log() { printf '[hsm] %s\n' "$*" >&2; }
json_campo() { python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]: d = d[k]
print(d)' "$@"; }
# tok <arquivo>: a 1a linha de um arquivo de token, com UM fim de linha (o
# `-field=token` do bao grava sem; sem isto o token cola no corpo JSON).
tok() { head -n1 "$1" | tr -d '\r\n'; echo; }
pin_novo() { ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(16))' > "$1" ); }
# cofre_req <metodo> <caminho-api>: token na 1a linha do stdin, corpo (se
# houver) no resto. O token vira cabecalho num arquivo dentro do conteiner,
# nunca argv. CA pinada; sem -k.
cofre_req() {
  : "${COFRE_ADDR:?https://<nome>:8200}" "${COFRE_CA:?ca.crt do cofre}"
  local rede=()
  if [ -n "${COFRE_REDE:-}" ]; then rede=(--network "$COFRE_REDE"); fi
  docker run --rm -i "${rede[@]}" -u 65532:65532 -v "$COFRE_CA:/ca.crt:ro,z" --entrypoint sh "$CURL_IMG" -c '
    IFS= read -r T; printf "X-Vault-Token: %s\n" "$T" > /tmp/h; cat > /tmp/corpo
    if [ -s /tmp/corpo ]; then set -- "$@" --data-binary @/tmp/corpo; fi
    exec curl -sS --fail-with-body --cacert /ca.crt -H @/tmp/h -X "$@"' sh "$1" "$COFRE_ADDR/v1/$2"
}
# Token do PIN: o 5o token do `cofre.sh configurar` (politica atlas-hsm-pin,
# create+read so em kv/data/atlas-hsm/<tenant>/*). atlas-gravacao e
# atlas-leitura NAO cobrem este prefixo (403 medido no lin-svr01, 21/12; card
# t_c906620d). As variaveis so sobrescrevem o caminho do arquivo.
TOKEN_PIN="$CUSTODIA_SEGREDOS/tokens/hsm-pin.token"
COFRE_TOKEN_FILE="${COFRE_TOKEN_FILE:-$TOKEN_PIN}"
COFRE_LEITURA_FILE="${COFRE_LEITURA_FILE:-$TOKEN_PIN}"
caminho_pin() { printf 'kv/data/atlas-hsm/%s/softhsm-%s' "${CUSTODIA_TENANT:?tenant uuid do lab}" "$LABEL"; }

case "${1:-}" in
imagens)
  docker build -q --target hsm -t "${HSM_IMAGEM:-custodia-hsm:f8}" "$AQUI" >/dev/null
  docker build -q --target cliente -t "${HSM_IMAGEM_CLIENTE:-custodia-hsm-cliente:f8}" "$AQUI" >/dev/null
  log "imagens prontas: ${HSM_IMAGEM:-custodia-hsm:f8} ${HSM_IMAGEM_CLIENTE:-custodia-hsm-cliente:f8}"
  ;;
init)
  install -d -m 0700 "$CUSTODIA_SEGREDOS" "$CUSTODIA_SEGREDOS/hsm"
  S="$CUSTODIA_SEGREDOS/hsm"
  if [ -e "$S/so.pin" ] || [ -e "$S/user.pin" ]; then log "ja ha PIN local em $S; init recusado"; exit 2; fi
  pin_novo "$S/so.pin"; pin_novo "$S/user.pin"
  # Conteiner de uso unico sobre o MESMO volume de tokens, sem rede e sem o
  # servidor no ar: o token nasce antes de o p11-kit exporta-lo.
  cat "$S/so.pin" "$S/user.pin" | dc run --rm -T --no-deps -e LABEL="$LABEL" --entrypoint bash hsm -c '
    IFS= read -r SOP; IFS= read -r UP; export SOP UP
    M=/usr/lib/softhsm/libsofthsm2.so
    if pkcs11-tool --module $M -L 2>/dev/null | grep -q "token label *: $LABEL\$"; then
      echo "token $LABEL ja existe; init recusado" >&2; exit 2; fi
    pkcs11-tool --module $M --init-token --slot-index 0 --label "$LABEL" --so-pin env:SOP >/dev/null
    pkcs11-tool --module $M --token-label "$LABEL" --login --login-type so --so-pin env:SOP --init-pin --pin env:UP >/dev/null
    pkcs11-tool --module $M -L | grep -E "token (label|model)|serial num"'
  log "token inicializado; SO-PIN e PIN em $S (0600), nao impressos. Proximo: pin-cofre"
  ;;
subir)
  dc up -d hsm
  for _ in $(seq 1 30); do dc exec -T hsm test -S /run/p11/p11.sock 2>/dev/null && break; sleep 1; done
  dc exec -T hsm stat -c 'socket=%n modo=%A dono=%u' /run/p11/p11.sock
  ;;
pin-cofre)
  S="$CUSTODIA_SEGREDOS/hsm"
  [ -s "$COFRE_TOKEN_FILE" ] || { log "falta o token do PIN $COFRE_TOKEN_FILE (cofre.sh configurar)"; exit 2; }
  for f in so.pin user.pin; do [ -s "$S/$f" ] || { log "falta $S/$f"; exit 2; }; done
  CAM="$(caminho_pin)"
  # cas=0: so cria. Se o segredo ja existe, o cofre recusa e nada e sobrescrito.
  { tok "$COFRE_TOKEN_FILE"
    python3 -c 'import json,sys; print(json.dumps({"options": {"cas": 0}, "data": {"so_pin": open(sys.argv[1]).read().strip(), "user_pin": open(sys.argv[2]).read().strip()}}))' "$S/so.pin" "$S/user.pin"
  } | cofre_req POST "$CAM" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print("gravado versao=%s" % d["version"])'
  # Confere POR HASH (o PIN nao aparece) antes de apagar a copia local.
  lido="$(tok "$COFRE_LEITURA_FILE" | cofre_req GET "$CAM" |
    python3 -c 'import hashlib,json,sys; d=json.load(sys.stdin)["data"]["data"]; print(hashlib.sha256((d["so_pin"]+":"+d["user_pin"]).encode()).hexdigest())')"
  local_h="$(python3 -c 'import hashlib,sys; print(hashlib.sha256((open(sys.argv[1]).read().strip()+":"+open(sys.argv[2]).read().strip()).encode()).hexdigest())' "$S/so.pin" "$S/user.pin")"
  [ "$lido" = "$local_h" ] || { log "PIN lido do cofre DIVERGE do local; copia local mantida"; exit 2; }
  rm -f "$S/so.pin" "$S/user.pin"
  log "PIN no cofre em $CAM (hash confere); copias locais apagadas"
  ;;
pin-runner)
  [ -s "$COFRE_LEITURA_FILE" ] || { log "falta o token do PIN $COFRE_LEITURA_FILE (cofre.sh configurar)"; exit 2; }
  install -d -m 0700 "$CUSTODIA_SEGREDOS/runner-hsm"
  P="$CUSTODIA_SEGREDOS/runner-hsm/pin"
  ( umask 077; tok "$COFRE_LEITURA_FILE" | cofre_req GET "$(caminho_pin)" |
      python3 -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["data"]["data"]["user_pin"])' > "$P.novo" )
  [ -s "$P.novo" ] || { rm -f "$P.novo"; log "PIN vazio do cofre"; exit 2; }
  mv -f "$P.novo" "$P"
  # O Runner-HSM 0.1.12 recusa pin_file com bit de grupo/outros (config.go).
  if [ "$(id -u)" != "$HUID" ]; then chown "$HUID:${HSM_GID:-10001}" "$P" 2>/dev/null ||
    log "aviso: chown $HUID falhou (sem root); o conteiner do Runner pode nao ler o pin_file"; fi
  log "pin_file 0600 do Runner escrito a partir do cofre (nao impresso)"
  ;;
configurar-runner)
  install -d -m 0700 "$CUSTODIA_SEGREDOS/runner-hsm"
  python3 -c 'import json,sys
plat, nome, label = sys.argv[2:5]
c = {"platform_url": plat, "name": nome, "state_dir": "/var/lib/cytracks/runner-hsm",
     "hsm": {"profile": "p11-kit", "modulo": "/usr/local/lib/p11-kit-client.so",
             "pin_file": "/run/secrets/hsm/pin", "slot": {"token_label": label},
             "env": {"P11_KIT_SERVER_ADDRESS": "unix:path=/run/p11/p11.sock"}}}
open(sys.argv[1], "w").write(json.dumps(c, indent=2) + "\n")' \
    "$CUSTODIA_SEGREDOS/runner-hsm/runner-hsm.json" "${CYTRACKS_PLATFORM_URL:?URL da plataforma}" \
    "${RUNNER_HSM_NOME:-runner-hsm-${PROJ}}" "$LABEL"
  chmod 0644 "$CUSTODIA_SEGREDOS/runner-hsm/runner-hsm.json"
  log "runner-hsm.json escrito (perfil p11-kit, token $LABEL)"
  ;;
binario)
  arq="${2:?}"; rel="${3:?}"; arch="${4:?}"
  esperado="$(json_campo "$rel" artifacts "$arch" sha256)"
  obtido="$(shasum -a 256 "$arq" | cut -d' ' -f1)"
  [ "$esperado" = "$obtido" ] || { log "sha256 DIVERGE: esperado $esperado obtido $obtido"; exit 2; }
  echo "binario ok sha256=$obtido versao=$(json_campo "$rel" latest_release) fonte=$(json_campo "$rel" source_commit)"
  ;;
destruir)
  [ "${2:-}" = "--sim-apagar-o-hsm" ] || { log "destruir exige --sim-apagar-o-hsm"; exit 2; }
  dc --profile runner down --remove-orphans
  docker volume rm "${PROJ}-tokens" "${PROJ}-socket" "${PROJ}-runner-estado" >/dev/null 2>&1 || true
  log "removidos por nome: conteineres, rede, volumes ${PROJ}-*"
  ;;
*) sed -n 2,15p "$0"; exit 2 ;;
esac
