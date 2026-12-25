#!/usr/bin/env bash
# testar-ocsp-v1.sh - prova OFFLINE do OCSP v1 (t_3ae6ab3c), em Docker, uid
# nao-root, rede interna sem saida: bateria testar-ocsp-v1.ps1 (codigo de
# producao, bordas do Windows em duble, openssl como CA) e sonda-ocsp-direta.sh
# contra um responder openssl real. NAO mede Windows: certutil, COM do Online
# Responder, AD, ACL NTFS, PowerShell 5.1. rc: 0 tudo verde; 1 falha.
set -uo pipefail
if [[ "${1:-}" != dentro ]]; then
  aqui="$(cd "$(dirname "$0")" && pwd)" rede="ocsp-v1-$$"
  img="mcr.microsoft.com/dotnet/sdk@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5"
  docker network create --internal --subnet 10.231.77.0/24 "$rede" >/dev/null || exit 1
  trap 'docker network rm "$rede" >/dev/null' EXIT
  docker run --rm --network "$rede" --ip 10.231.77.10 --add-host dc01.delinea.lab:10.231.77.10 --tmpfs /tmp:mode=1777,exec \
    -u "$(id -u):$(id -g)" -e HOME=/tmp -e TZ=UTC -v "$aqui":/src:ro "$img" bash /src/testar-ocsp-v1.sh dentro
  exit $?
fi
falhas=0 F=/tmp/fix
mkdir -p "$F/db" /tmp/alvo && cd "$F" || exit 1
ok() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FALHA $1: lido '$2', esperado '$3'"; falhas=$((falhas + 1)); fi; }
touch db/index.txt db/vazio.txt
echo 01 >db/crlnumber
for c in ca imp; do
  openssl req -x509 -newkey rsa:2048 -nodes -keyout $c.key -out $c.pem -subj "/CN=Delinea Lab Issuing CA" -days 2 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  openssl x509 -in $c.pem -outform DER -out $c.der
done
H=http://dc01.delinea.lab
CDP="crlDistributionPoints=URI:$H/CertEnroll/Delinea%20Lab%20Issuing%20CA.crl"
AIA="authorityInfoAccess=caIssuers;URI:$H/CertEnroll/dc01.delinea.lab_Delinea%20Lab%20Issuing%20CA.crt"
printf '%s\n' "$CDP" "$AIA" authorityKeyIdentifier=keyid >f9g.ext
printf '%s\n' "$CDP" "$AIA,OCSP;URI:$H/ocsp" authorityKeyIdentifier=keyid >ocsp.ext
printf '%s\n' extendedKeyUsage=OCSPSigning authorityKeyIdentifier=keyid >resp.ext
printf '%s\n' extendedKeyUsage=OCSPSigning,serverAuth authorityKeyIdentifier=keyid >eku.ext
# nome:extensoes:CA. falso = delegado de uma CA impostora de mesmo nome.
for x in f9g:f9g:ca viva:ocsp:ca resp:resp:ca eku:eku:ca falso:resp:imp; do
  IFS=: read -r n e c <<<"$x"
  openssl req -newkey rsa:2048 -nodes -keyout "$n.key" -out "$n.csr" -subj "/CN=$n.delinea.lab" 2>/dev/null
  openssl x509 -req -in "$n.csr" -CA "$c.pem" -CAkey "$c.key" -CAcreateserial -days 1 -extfile "$e.ext" -out "$n.pem" 2>/dev/null
  openssl x509 -in "$n.pem" -outform DER -out "$n.der"
done
printf '%s\n' '[ca]' 'default_ca=X' '[X]' 'database=db/index.txt' 'crlnumber=db/crlnumber' default_md=sha256 default_crl_days=1 \
  certificate=ca.pem private_key=ca.key crl_extensions=e '[e]' authorityKeyIdentifier=keyid >ca.cnf
openssl ca -config ca.cnf -revoke f9g.pem 2>/dev/null
openssl ca -config ca.cnf -gencrl -crlsec 1 2>/dev/null | openssl crl -outform DER -out velha.der
LC_ALL=C grep -nP '[^\x00-\x7F]' /src/*ocsp*
ok "ASCII puro (PS 5.1 le .ps1 sem BOM como ANSI)" $? 1
echo "## sonda direta contra responder openssl real (porta 80)"
pin="$(sha256sum ca.der | cut -d' ' -f1)" pid=""
sonda() { bash /src/sonda-ocsp-direta.sh --raiz ca.pem --leaf f9g.pem --pin "${2:-$pin}" --esperado "$1" >/tmp/s.out 2>&1; echo $?; }
servir() { # assinante indice extras
  [[ -z "$pid" ]] || { kill "$pid" && wait "$pid"; } 2>/dev/null
  openssl ocsp -index "$2" -port 80 -CA ca.pem -rsigner "$1.pem" -rkey "$1.key" "${@:3}" >/dev/null 2>&1 &
  pid=$!
  sleep 1
}
servir resp db/index.txt -nmin 60; ok "revoked, delegado da CA" "$(sonda revoked)" 0
sed -n 's/^PROVA //p' /tmp/s.out >/tmp/prova
ok "good esperado e revoked lido" "$(sonda good) $(cat /tmp/s.out)" "1 FAIL status diferente de good"
ok "raiz fora do pin" "$(sonda revoked "$(sha256sum imp.der | cut -d' ' -f1)")" 2
servir resp db/index.txt; ok "sem nextUpdate" "$(sonda revoked) $(cat /tmp/s.out)" "1 FAIL resposta sem thisUpdate ou nextUpdate"
servir falso db/index.txt -nmin 60; ok "assinante de CA impostora" "$(sonda revoked) $(cat /tmp/s.out)" "1 FAIL resposta OCSP nao verificada"
servir resp db/vazio.txt -nmin 60; ok "unknown" "$(sonda revoked) $(cat /tmp/s.out)" "1 FAIL status diferente de revoked"
kill "$pid" && wait "$pid" 2>/dev/null; ok "responder parado" "$(sonda revoked)" 3
# shellcheck disable=SC2016 # $ e do PowerShell
pwsh -NoProfile -Command '$l=[Net.HttpListener]::new();$l.Prefixes.Add("http://*:80/");$l.Start();$c=$l.GetContext();$c.Response.Redirect("http://dc01.delinea.lab:8080/ocsp");$c.Response.Close();Start-Sleep 1' &
sleep 3
ok "302 nao seguido" "$(sonda revoked) $(cat /tmp/s.out)" "1 FAIL HTTP 302, esperado 200 direto"
wait

echo "## bateria"
cp /src/*.ps1 /src/sonda*.sh /tmp/alvo/ && (cd /tmp/alvo && sha256sum -- * | sed 's#  #  lab/pki-adcs/#' >/tmp/selo && mv /tmp/selo SHA256SUMS)
cp -R "$F" /tmp/run && cd /tmp/run && PROVA="$(cat /tmp/prova)" pwsh -NoProfile -File /src/testar-ocsp-v1.ps1 -Dir /tmp/alvo -Fix /tmp/run
ok "bateria" $? 0
echo "# fim testar-ocsp-v1 falhas=$falhas"
[[ $falhas -eq 0 ]]
