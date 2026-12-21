#!/usr/bin/env bash
# Receita do cofre da custodia (missao-100 F-6, card t_0fd344a7).
# Uso (no host do cofre, com as variaveis do README exportadas):
#   cofre.sh subir         sobe o OpenBao (volume nomeado, TLS)
#   cofre.sh init          init 1/1; grava init.json 0600 em CUSTODIA_SEGREDOS; nao imprime
#   cofre.sh unseal        le a unseal key do STDIN (nunca argv) e desela
#   cofre.sh configurar    audit, KV v2 cas, PKI BYOV, politicas E5/E7 e do PIN do HSM, tokens
#   cofre.sh revogar-root  revoga o root token e o apaga do init.json
#   cofre.sh binario <arquivo> <release.json> <linux_amd64|linux_arm64>
#   cofre.sh runner        sobe o Runner-Vault (compose.runner.yaml) na rede do cofre
#   cofre.sh destruir --sim-apagar-o-cofre   apaga conteineres e volumes POR NOME
# Nenhum segredo vai para argv, env de `docker`, stdout ou repositorio: o token
# entra no `bao` pela primeira linha do stdin (`read`), dentro do conteiner.
set -euo pipefail
AQUI="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
: "${CUSTODIA_FQDN:?}" "${CUSTODIA_SEGREDOS:?}" "${CUSTODIA_TLS:?}"
PROJ="${CUSTODIA_PROJETO:-custodia}"
RUID="${RUNNER_VAULT_UID:-65532}"
RGID="${RUNNER_VAULT_GID:-65532}"
dc() { docker compose -f "$AQUI/compose.yaml" "$@"; }
dcr() { docker compose -f "$AQUI/compose.runner.yaml" "$@"; }
log() { printf '[cofre] %s\n' "$*" >&2; }

# bao_tok <arquivo-com-token> <args...>: token pela 1a linha do stdin; o resto
# do stdin (se houver, via BAO_STDIN) segue para o `bao`.
bao_tok() {
  local arq="$1"; shift
  { head -n1 "$arq"; if [ -n "${BAO_STDIN:-}" ]; then printf '%s\n' "$BAO_STDIN"; fi; } |
    dc exec -T openbao sh -c 'IFS= read -r BAO_TOKEN; export BAO_TOKEN; exec bao "$@"' sh "$@"
}
json_campo() { python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]: d = d[k]
print(d)' "$@"; }
root_arq() {
  local a="$CUSTODIA_SEGREDOS/.root.token"
  ( umask 077; json_campo "$CUSTODIA_SEGREDOS/init.json" root_token > "$a" )
  printf '%s' "$a"
}
estado() { dc exec -T openbao bao status -format=json 2>/dev/null || true; }

case "${1:-}" in
subir)
  install -d -m 0700 "$CUSTODIA_SEGREDOS"
  for f in bao.crt bao.key ca.crt; do [ -s "$CUSTODIA_TLS/$f" ] || { log "falta $CUSTODIA_TLS/$f"; exit 2; }; done
  dc --progress quiet up -d openbao
  for _ in $(seq 1 30); do grep -q '"initialized"' <<<"$(estado)" && break; sleep 1; done
  estado | python3 -c 'import json,sys; d=json.load(sys.stdin); print("initialized=%s sealed=%s version=%s" % (d["initialized"], d["sealed"], d["version"]))'
  ;;
init)
  if grep -q '"initialized": true' <<<"$(estado)"; then log "ja inicializado; init recusado"; exit 2; fi
  ( umask 077; dc exec -T openbao bao operator init -key-shares=1 -key-threshold=1 -format=json > "$CUSTODIA_SEGREDOS/init.json" )
  log "init.json gravado em $CUSTODIA_SEGREDOS (0600). Nao imprimi a chave nem o token."
  log "H1: levar a unseal key para fora da VM e do chat; depois 'cofre.sh revogar-root'."
  ;;
unseal)
  # A chave chega pelo stdin; dentro do conteiner vira corpo JSON do PUT.
  dc exec -T openbao sh -c 'IFS= read -r K; printf "{\"key\":\"%s\"}" "$K" | bao write -format=json sys/unseal -' |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print("sealed=%s" % d["data"]["sealed"])'
  ;;
configurar)
  TENANT="${CUSTODIA_TENANT:?tenant do lab (LABBR), nunca o raiz}"
  # O Runner-Vault recusa o boot com prefixo fora de
  # <mount>/data/atlas/<tenant_id uuid>/ (agent/vault/gravacao_config.go).
  # Recusar aqui evita politica gravada para um tenant que o Runner nao aceita.
  grep -qE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' <<<"$TENANT" ||
    { log "CUSTODIA_TENANT tem de ser o UUID do tenant (minusculo), recebido: $TENANT"; exit 2; }
  R="$(root_arq)"
  trap 'rm -f "$R"' EXIT
  # Audit vem do bao.hcl (declarativo). Sem ele, nada de configurar.
  grep -q '"file/"' <<<"$(bao_tok "$R" audit list -format=json)" ||
    { log "audit device file/ ausente: confira o bloco audit do bao.hcl"; exit 2; }
  if ! grep -q '"kv/"' <<<"$(bao_tok "$R" secrets list -format=json)"; then
    bao_tok "$R" secrets enable -path=kv -version=2 kv >/dev/null
    bao_tok "$R" write kv/config cas_required=true >/dev/null
  fi
  # PKI para BYOV: CA raiz do LAB dentro do cofre, role com allowlist.
  if ! grep -q '"pki/"' <<<"$(bao_tok "$R" secrets list -format=json)"; then
    bao_tok "$R" secrets enable -path=pki pki >/dev/null
    bao_tok "$R" secrets tune -max-lease-ttl=87600h pki >/dev/null
    bao_tok "$R" write -field=serial_number pki/root/generate/internal \
      common_name="Atlas Custodia LAB Root (${PROJ})" ttl=87600h issuer_name=custodia-lab-root >/dev/null
    bao_tok "$R" write pki/roles/byov-lab allowed_domains=delinea.lab allow_subdomains=true \
      allow_any_name=false enforce_hostnames=true max_ttl=720h >/dev/null
  fi
  # Politicas E5/E7 (ADR COFRE-E-HSM-NA-GERACAO-20261105; prova em
  # docs/evidencia/t_6baa405b/prova-politicas-openbao.sh), prefixo do tenant.
  LS='path "auth/token/lookup-self" { capabilities = ["read"] }'
  BAO_STDIN="path \"kv/data/atlas/${TENANT}/*\" { capabilities = [\"read\"] min_wrapping_ttl = \"1s\" max_wrapping_ttl = \"120s\" }
path \"sys/wrapping/wrap\" { capabilities = [\"update\"] min_wrapping_ttl = \"1s\" max_wrapping_ttl = \"120s\" }
path \"auth/token/revoke\" { capabilities = [\"update\"] }
$LS" bao_tok "$R" policy write atlas-leitura - >/dev/null
  BAO_STDIN="path \"kv/data/atlas/${TENANT}/*\" { capabilities = [\"create\"] }
path \"kv/metadata/atlas/${TENANT}/*\" { capabilities = [\"read\"] }
path \"kv/data/atlas-spki/${TENANT}/*\" { capabilities = [\"create\", \"read\"] }
$LS" bao_tok "$R" policy write atlas-gravacao - >/dev/null
  BAO_STDIN="path \"auth/token/create/atlas-wrap-only\" { capabilities = [\"update\"] }
path \"auth/token/lookup\" { capabilities = [\"update\"] }
path \"auth/token/revoke\" { capabilities = [\"update\"] }
$LS" bao_tok "$R" policy write atlas-wrap-issuer - >/dev/null
  BAO_STDIN='path "sys/wrapping/wrap" { capabilities = ["update"] }' \
    bao_tok "$R" policy write atlas-wrap-only - >/dev/null
  BAO_STDIN="path \"pki/issue/byov-lab\" { capabilities = [\"update\"] }
$LS" bao_tok "$R" policy write atlas-pki-byov - >/dev/null
  # PIN do SoftHSM (F-8, hsm.sh pin-cofre e pin-runner; card t_c906620d). Prefixo
  # PROPRIO, atlas-hsm/<tenant>/: medido no lin-svr01 em 21/12, atlas-gravacao
  # tomava 403 ali, e atlas-leitura exige wrap, que o pin-runner nao usa. Nenhuma
  # das duas foi afrouxada. create (sem update: o PIN nao e sobrescrito) e read
  # do dado, read da metadata. Sem list, sem delete, nenhum outro prefixo.
  BAO_STDIN="path \"kv/data/atlas-hsm/${TENANT}/*\" { capabilities = [\"create\", \"read\"] }
path \"kv/metadata/atlas-hsm/${TENANT}/*\" { capabilities = [\"read\"] }
$LS" bao_tok "$R" policy write atlas-hsm-pin - >/dev/null
  # orphan=true: o token criado pelo root e FILHO dele, e `revogar-root` revoga
  # a arvore inteira. Medido no ensaio rodada 3: os 4 tokens morreram com o root
  # e todo pedido do Runner tomou 403 (inclusive o PKI). Orfao sobrevive.
  for p in atlas-leitura atlas-gravacao atlas-wrap-issuer atlas-pki-byov atlas-hsm-pin; do
    bao_tok "$R" write "auth/token/roles/$p" allowed_policies="$p" token_no_default_policy=true orphan=true >/dev/null
  done
  bao_tok "$R" write auth/token/roles/atlas-wrap-only allowed_policies=atlas-wrap-only orphan=true \
    renewable=false token_ttl=120 token_explicit_max_ttl=120 token_num_uses=1 token_no_default_policy=true >/dev/null
  install -d -m 0700 "$CUSTODIA_SEGREDOS/tokens" "$CUSTODIA_SEGREDOS/runner-estado"
  for par in leitura:atlas-leitura gravacao:atlas-gravacao emissora:atlas-wrap-issuer pki-byov:atlas-pki-byov hsm-pin:atlas-hsm-pin; do
    f="$CUSTODIA_SEGREDOS/tokens/${par%%:*}.token"
    [ -s "$f" ] && continue
    ( umask 077; bao_tok "$R" token create -role="${par#*:}" -field=token | tr -d '\r\n' > "$f"; echo >> "$f" )
  done
  python3 -c 'import json,sys
fqdn, tenant, plat, nome = sys.argv[2:6]
c = {"platform_url": plat, "name": nome, "state_dir": "/var/lib/cytracks/runner-vault",
     "cofre": {"endereco": "https://%s:8200" % fqdn,
               "token_file": "/run/secrets/cofre/leitura.token",
               "ca_file": "/etc/cytracks/cofre-ca.crt",
               "allowlist": ["%s:8200" % fqdn],
               "wrap_issuer": {"segredo_file": "/run/secrets/cofre/emissora.token"},
               "gravacao": {"segredo_file": "/run/secrets/cofre/gravacao.token",
                            "destinos_permitidos": [{"prefixo": "kv/data/atlas/%s/" % tenant}]}}}
open(sys.argv[1], "w").write(json.dumps(c, indent=2) + "\n")' \
    "$CUSTODIA_SEGREDOS/runner-vault.json" "$CUSTODIA_FQDN" "$TENANT" \
    "${CYTRACKS_PLATFORM_URL:?URL da plataforma (Skytap: a servida)}" "${RUNNER_VAULT_NOME:-runner-vault-${PROJ}}"
  chmod 0644 "$CUSTODIA_SEGREDOS/runner-vault.json"
  # O Runner-Vault recusa token com bit fora de 0600 ou de outro uid.
  if [ "$(id -u)" != "$RUID" ]; then
    chown -R "$RUID:$RGID" "$CUSTODIA_SEGREDOS/tokens" "$CUSTODIA_SEGREDOS/runner-estado" ||
      { log "chown para $RUID falhou: rode como root (sudo) no host do cofre"; exit 2; }
  fi
  log "configurado: audit file, kv v2 cas_required, pki byov-lab, 6 politicas, 5 tokens 0600"
  ;;
revogar-root)
  R="$(root_arq)"
  trap 'rm -f "$R"' EXIT
  bao_tok "$R" token revoke -self >/dev/null
  python3 -c 'import json,sys
p = sys.argv[1]; d = json.load(open(p)); d.pop("root_token", None)
open(p, "w").write(json.dumps(d))' "$CUSTODIA_SEGREDOS/init.json"
  log "root token revogado e apagado do init.json; resta a unseal key para o H1 tirar da VM"
  ;;
binario)
  arq="${2:?}"; rel="${3:?}"; arch="${4:?}"
  esperado="$(json_campo "$rel" artifacts "$arch" sha256)"
  obtido="$(shasum -a 256 "$arq" | cut -d' ' -f1)"
  [ "$esperado" = "$obtido" ] || { log "sha256 DIVERGE: esperado $esperado obtido $obtido"; exit 2; }
  echo "binario ok sha256=$obtido versao=$(json_campo "$rel" latest_release)"
  ;;
runner)
  [ -s "$CUSTODIA_SEGREDOS/runner-vault.json" ] || { log "rode 'cofre.sh configurar' antes"; exit 2; }
  dcr --progress quiet up -d runner-vault
  ;;
destruir)
  [ "${2:-}" = "--sim-apagar-o-cofre" ] || { log "destruir exige --sim-apagar-o-cofre"; exit 2; }
  # Runner por nome de projeto: `down` sem -f nao exige as variaveis do Runner.
  docker compose -p "${PROJ}-runner" down --remove-orphans
  dc down --remove-orphans
  docker volume rm "${PROJ}-openbao-dados" "${PROJ}-openbao-auditoria" >/dev/null 2>&1 || true
  log "removidos por nome: conteineres, rede, volumes ${PROJ}-openbao-*"
  ;;
*) sed -n 2,12p "$0"; exit 2 ;;
esac
