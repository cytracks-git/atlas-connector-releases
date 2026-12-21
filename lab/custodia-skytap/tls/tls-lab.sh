#!/usr/bin/env bash
# CA interna do LAB + certificado do cofre (missao-100 F-6b). Sem segredo no repo.
# Uso (root, no host do cofre):  tls-lab.sh [FQDN] [DIR_TLS] [DIR_CA]
#   FQDN    padrao lin-svr01.delinea.lab (SAN do certificado do cofre)
#   DIR_TLS padrao /srv/custodia/tls  (vai para o container: ca.crt, bao.crt, bao.key)
#   DIR_CA  padrao /srv/custodia/ca   (FICA no host: ca.key 0600, nunca montada)
# Instala a CA nos trust anchors do host (update-ca-trust) quando existir.
set -euo pipefail
FQDN="${1:-lin-svr01.delinea.lab}"; TLS="${2:-/srv/custodia/tls}"; CA="${3:-/srv/custodia/ca}"
[ "$(id -u)" = 0 ] || { echo "rode como root" >&2; exit 2; }
install -d -m 0755 "$TLS"; install -d -m 0700 "$CA"
if [ ! -s "$CA/ca.key" ]; then
  ( umask 077; openssl genrsa -out "$CA/ca.key" 4096 2>/dev/null )
  openssl req -x509 -new -key "$CA/ca.key" -sha256 -days 3650 \
    -subj "/C=BR/O=Delinea Lab/CN=Delinea Lab Root CA (missao-100)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" -out "$TLS/ca.crt"
fi
( umask 077; openssl genrsa -out "$TLS/bao.key" 2048 2>/dev/null )
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
openssl req -new -key "$TLS/bao.key" -subj "/CN=$FQDN" -out "$T/bao.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$FQDN" > "$T/ext"
openssl x509 -req -in "$T/bao.csr" -CA "$TLS/ca.crt" -CAkey "$CA/ca.key" -CAcreateserial -CAserial "$CA/ca.srl" \
  -sha256 -days 825 -extfile "$T/ext" -out "$TLS/bao.crt" 2>/dev/null
chown 100:100 "$TLS/bao.key" 2>/dev/null || true; chmod 0600 "$TLS/bao.key"; chmod 0644 "$TLS/bao.crt" "$TLS/ca.crt"
openssl verify -CAfile "$TLS/ca.crt" "$TLS/bao.crt"
openssl x509 -in "$TLS/bao.crt" -noout -subject -issuer -enddate -ext subjectAltName
if [ -d /etc/pki/ca-trust/source/anchors ]; then
  cp "$TLS/ca.crt" /etc/pki/ca-trust/source/anchors/delinea-lab-root.crt && update-ca-trust && echo "CA instalada nos trust anchors"
fi
