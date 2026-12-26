#!/usr/bin/env bash
# sonda-ocsp-direta.sh - na lin-app01, ANTES do AIA (parecer CISO OCSP, condicao
# 4): um POST em http://dc01.delinea.lab/ocsp para uma folha sem URI OCSP, sem
# proxy nem redirecionamento, e a resposta verificada so ate a raiz do pin. O nome
# tem de resolver so para --ip (IPv4 interno autorizado do DC01), conferido ANTES
# de conectar; a conexao vai para esse IP, sem nova resolucao.
# A linha PROVA e publica e alimenta -ProvaLinApp01 do adcs-ocsp-v1.ps1.
# Uso: sonda-ocsp-direta.sh --ip IPV4 --raiz raiz.pem --leaf leaf.pem --pin SHA256_DER --esperado good|revoked
# rc: 0 conforme; 1 divergencia; 2 uso, --ip nao interno ou raiz fora do pin; 3 sem resposta (nao medido).
set -uo pipefail
NOME=dc01.delinea.lab IP="" RAIZ="" LEAF="" PIN="" ESPERADO=""
parar() { echo "$2"; exit "$1"; }
while [[ $# -gt 1 ]]; do
  case "$1" in --ip) IP="$2" ;; --raiz) RAIZ="$2" ;; --leaf) LEAF="$2" ;; --pin) PIN="$2" ;; --esperado) ESPERADO="$2" ;; *) parar 2 "uso: $1" ;; esac
  shift 2
done
[[ $# -eq 0 && -s "$RAIZ" && -s "$LEAF" && "$ESPERADO" =~ ^(good|revoked)$ ]] || parar 2 "uso: --ip --raiz --leaf --pin --esperado good|revoked"
# Decimal sem zero a esquerda: 010.x pode ser lido como octal, outro endereco.
O='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
[[ "$IP" =~ ^(10\.$O|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.$O\.$O$ ]] || parar 2 "RECUSADO --ip nao e IPv4 interno"
PIN="$(printf '%s' "$PIN" | tr -d ':' | tr 'A-F' 'a-f')"
[[ "$(openssl x509 -in "$RAIZ" -outform DER | sha256sum | cut -d' ' -f1)" == "$PIN" ]] || parar 2 "RECUSADO raiz fora do pin"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
confia=(-CAfile "$RAIZ" -no-CApath -no-CAstore)
openssl verify "${confia[@]}" "$LEAF" >/dev/null 2>&1 || parar 2 "RECUSADO folha nao fecha ate a raiz do pin"
openssl ocsp -issuer "$RAIZ" -cert "$LEAF" -no_nonce -reqout "$T/req" >/dev/null 2>&1 || parar 2 "pedido OCSP nao gerado"
resolvido="$(getent ahostsv4 "$NOME" 2>/dev/null | awk '{print $1}' | sort -u)"
[[ -n "$resolvido" ]] || parar 3 "NAO_MEDIDO nome do responder nao resolve"
[[ "$resolvido" == "$IP" ]] || parar 1 "FAIL nome do responder nao resolve so para o --ip autorizado: nada enviado"
http="$(curl -q -sS --proto '=http' --noproxy '*' --resolve "$NOME:80:$IP" --max-redirs 0 --max-time 15 -H 'Content-Type: application/ocsp-request' \
  --data-binary "@$T/req" -o "$T/resp" -w '%{http_code}' "http://$NOME/ocsp" 2>/dev/null)" || parar 3 "NAO_MEDIDO sem resposta HTTP do responder"
medido="$(date +%s)"
[[ "$http" == 200 ]] || parar 1 "FAIL HTTP $http, esperado 200 direto"
# O openssl so AVISA (rc=0) quando o tempo e invalido: a validade e conferida abaixo, em numeros.
openssl ocsp -respin "$T/resp" -issuer "$RAIZ" -cert "$LEAF" -no_nonce "${confia[@]}" >"$T/out" 2>&1 || parar 1 "FAIL resposta OCSP nao verificada"
grep -q '^Response verify OK' "$T/out" || parar 1 "FAIL assinatura da resposta nao verificada"
epoca() { # campo -> segundos; vazio, repetido ou ilegivel falha (date -d "" daria hoje)
  local v
  v="$(sed -n "s/^[[:space:]]*$1: //p" "$T/out")"
  [[ -n "$v" ]] && v="$(date -d "$v" +%s 2>/dev/null)" && [[ "$v" =~ ^[1-9][0-9]{0,10}$ ]] && echo "$v"
}
this="$(epoca 'This Update')" || parar 1 "FAIL resposta sem thisUpdate ou nextUpdate"
prox="$(epoca 'Next Update')" || parar 1 "FAIL resposta sem thisUpdate ou nextUpdate"
grep -qxF "$LEAF: $ESPERADO" "$T/out" || parar 1 "FAIL status diferente de $ESPERADO"
serial="$(openssl x509 -in "$LEAF" -noout -serial | cut -d= -f2)"
agora="$(date +%s)"
((this <= medido && medido <= agora && agora < prox && agora - medido <= 3600)) || parar 1 "FAIL resposta fora da validade"
echo "PASS OCSP direto: HTTP 200, assinatura e cadeia ate o pin, serial $serial $ESPERADO"
echo "PROVA ocsp1;serial=$serial;estado=$ESPERADO;raiz=$PIN;medido=$medido;this=$this;next=$prox"
