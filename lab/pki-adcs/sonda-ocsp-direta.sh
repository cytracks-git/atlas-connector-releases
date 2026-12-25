#!/usr/bin/env bash
# sonda-ocsp-direta.sh - na lin-app01, ANTES do AIA (parecer CISO OCSP, condicao
# 4): um POST em http://dc01.delinea.lab/ocsp para uma folha sem URI OCSP, sem
# proxy nem redirecionamento, e a resposta verificada so ate a raiz do pin.
# A linha PROVA e publica e alimenta -ProvaLinApp01 do adcs-ocsp-v1.ps1.
# Uso: sonda-ocsp-direta.sh --raiz raiz.pem --leaf leaf.pem --pin SHA256_DER --esperado good|revoked
# rc: 0 conforme; 1 divergencia; 2 uso ou raiz fora do pin; 3 sem resposta (nao medido).
set -uo pipefail
URL=http://dc01.delinea.lab/ocsp RAIZ="" LEAF="" PIN="" ESPERADO=""
parar() { echo "$2"; exit "$1"; }
while [[ $# -gt 1 ]]; do
  case "$1" in --raiz) RAIZ="$2" ;; --leaf) LEAF="$2" ;; --pin) PIN="$2" ;; --esperado) ESPERADO="$2" ;; *) parar 2 "uso: $1" ;; esac
  shift 2
done
[[ $# -eq 0 && -s "$RAIZ" && -s "$LEAF" && "$ESPERADO" =~ ^(good|revoked)$ ]] || parar 2 "uso: --raiz --leaf --pin --esperado good|revoked"
PIN="$(printf '%s' "$PIN" | tr -d ':' | tr 'A-F' 'a-f')"
[[ "$(openssl x509 -in "$RAIZ" -outform DER | sha256sum | cut -d' ' -f1)" == "$PIN" ]] || parar 2 "RECUSADO raiz fora do pin"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
confia=(-CAfile "$RAIZ" -no-CApath -no-CAstore)
openssl verify "${confia[@]}" "$LEAF" >/dev/null 2>&1 || parar 2 "RECUSADO folha nao fecha ate a raiz do pin"
openssl ocsp -issuer "$RAIZ" -cert "$LEAF" -no_nonce -reqout "$T/req" >/dev/null 2>&1 || parar 2 "pedido OCSP nao gerado"
lido="$(curl -q -sS --noproxy '*' --max-redirs 0 --max-time 15 -H 'Content-Type: application/ocsp-request' \
  --data-binary "@$T/req" -o "$T/resp" -w '%{http_code} %{remote_ip}' "$URL" 2>/dev/null)" || parar 3 "NAO_MEDIDO sem resposta HTTP do responder"
http="${lido%% *}" ip="${lido##* }"
[[ "$ip" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] || parar 1 "FAIL endereco do responder nao e interno"
[[ "$http" == 200 ]] || parar 1 "FAIL HTTP $http, esperado 200 direto"
# -validity_period cobra thisUpdate nao futuro e nextUpdate vigente; o openssl so
# AVISA (rc=0) quando o tempo e invalido, por isso o texto tambem e conferido.
openssl ocsp -respin "$T/resp" -issuer "$RAIZ" -cert "$LEAF" -no_nonce "${confia[@]}" -validity_period 300 >"$T/out" 2>&1 || parar 1 "FAIL resposta OCSP nao verificada"
grep -q '^Response verify OK' "$T/out" || parar 1 "FAIL assinatura da resposta nao verificada"
! grep -q 'Status times invalid' "$T/out" || parar 1 "FAIL resposta fora da validade"
this="$(sed -n 's/^[[:space:]]*This Update: //p' "$T/out")"
prox="$(sed -n 's/^[[:space:]]*Next Update: //p' "$T/out")"
[[ -n "$this" && -n "$prox" ]] || parar 1 "FAIL resposta sem thisUpdate ou nextUpdate"
grep -qxF "$LEAF: $ESPERADO" "$T/out" || parar 1 "FAIL status diferente de $ESPERADO"
serial="$(openssl x509 -in "$LEAF" -noout -serial | cut -d= -f2)"
echo "PASS OCSP direto: HTTP 200, assinatura e cadeia ate o pin, serial $serial $ESPERADO"
echo "PROVA ocsp1;serial=$serial;estado=$ESPERADO;raiz=$PIN;medido=$(date +%s);this=$(date -d "$this" +%s);next=$(date -d "$prox" +%s)"
