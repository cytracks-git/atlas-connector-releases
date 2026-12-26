#!/usr/bin/env bash
# testar-ocsp-v1.sh - prova OFFLINE do OCSP v1 (t_3ae6ab3c), em Docker, uid
# nao-root, rede interna sem saida: bateria testar-ocsp-v1.ps1 (codigo de
# producao, bordas do Windows em duble, openssl como CA) e sonda-ocsp-direta.sh
# contra um responder openssl real. NAO mede Windows: certutil, COM do Online
# Responder, AD, ACL NTFS, PowerShell 5.1. rc: 0 tudo verde; 1 falha.
set -uo pipefail
if [[ "${1:-}" != dentro ]]; then
  aqui="$(cd "$(dirname "$0")" && pwd)" rede="ocsp-v1-$$" rc=0
  img="mcr.microsoft.com/dotnet/sdk@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5"
  docker network create --internal --subnet 10.231.77.0/24 "$rede" >/dev/null || exit 1
  trap 'docker network rm "$rede" >/dev/null' EXIT
  rodar() { # endereco do nome do responder, parte
    docker run --rm --network "$rede" --ip 10.231.77.10 --add-host "dc01.delinea.lab:$1" --tmpfs /tmp:mode=1777,exec \
      -u "$(id -u):$(id -g)" -e HOME=/tmp -e TZ=UTC -v "$aqui":/src:ro "$img" bash /src/testar-ocsp-v1.sh dentro "$2"
  }
  rodar 127.0.0.1 destino || rc=1
  rodar 10.231.77.10 bateria || rc=1
  exit "$rc"
fi
falhas=0 F=/tmp/fix
mkdir -p "$F/db" /tmp/alvo /tmp/falso && cd "$F" || exit 1
ok() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FALHA $1: lido '$2', esperado '$3'"; falhas=$((falhas + 1)); fi; }
fim() { echo "# fim testar-ocsp-v1 $1 falhas=$falhas"; [[ $falhas -eq 0 ]]; exit; }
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
pin="$(sha256sum ca.der | cut -d' ' -f1)" pid="" IP=10.231.77.10
sonda() { bash /src/sonda-ocsp-direta.sh --ip "$IP" --raiz ca.pem --leaf f9g.pem --pin "${2:-$pin}" --esperado "$1" >/tmp/s.out 2>&1; echo $?; }
falso() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"/tmp/falso/$1" && chmod +x "/tmp/falso/$1"; } # troca um comando so na sonda
if [[ "${2:-}" == destino ]]; then
  echo "## destino: o nome do responder aponta para loopback, com um receptor que conta conexoes"
  # shellcheck disable=SC2016 # $ e do PowerShell
  pwsh -NoProfile -Command '$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,80);$l.Start();while($true){$c=$l.AcceptTcpClient();[IO.File]::AppendAllText("/tmp/con","x`n");$c.Close()}' &
  sleep 3
  curl -s --noproxy '*' --max-time 3 "$H/ocsp" >/dev/null
  ok "controle positivo: o receptor conta a conexao do curl" "$(wc -l </tmp/con)" 1
  ok "nome em loopback" "$(sonda revoked) $(cat /tmp/s.out)" "1 FAIL nome do responder nao resolve so para o --ip autorizado: nada enviado"
  for IP in 127.0.0.1 8.8.8.8 172.32.0.1 010.231.77.10 10.231.77.256 10.231.77.10x 10.231.77 ""; do
    ok "--ip '$IP'" "$(sonda revoked) $(cat /tmp/s.out)" "2 RECUSADO --ip nao e IPv4 interno"
  done
  IP=10.231.77.10
  falso getent 'printf "10.231.77.10 STREAM a\n127.0.0.1 STREAM a\n"'
  ok "nome com um endereco a mais" "$(PATH=/tmp/falso:$PATH sonda revoked) $(cat /tmp/s.out)" "1 FAIL nome do responder nao resolve so para o --ip autorizado: nada enviado"
  falso getent 'exit 2'
  ok "nome que nao resolve" "$(PATH=/tmp/falso:$PATH sonda revoked)" 3
  # O nome muda depois da conferencia: sem fixar o IP, o curl resolveria de novo, em loopback.
  falso getent 'echo "10.231.77.10 STREAM a"'
  ok "nome trocado depois da conferencia: vai ao IP fixado, sem servico ali" "$(PATH=/tmp/falso:$PATH sonda revoked)" 3
  sleep 1
  ok "zero conexoes da sonda no receptor" "$(wc -l </tmp/con)" 1
  kill %1
  fim destino
fi
LC_ALL=C grep -nP '[^\x00-\x7F]' /src/*ocsp*
ok "ASCII puro (PS 5.1 le .ps1 sem BOM como ANSI)" $? 1
echo "## sonda direta contra responder openssl real (porta 80)"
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
# Relogio da sonda deslocado: 1o numero na medicao, 2o na conferencia final (segundos).
relogio() {
  printf '%s\n' "$1" "$2" >/tmp/desvio
  # shellcheck disable=SC2016 # $ e do comando falso
  falso date 'if [[ "$*" != +%s ]]; then exec /usr/bin/date "$@"; fi; d="$(head -1 /tmp/desvio)"; sed -i 1d /tmp/desvio; echo $(($(/usr/bin/date +%s) + d))'
  echo "$(PATH=/tmp/falso:$PATH sonda revoked) $(tail -1 /tmp/s.out | cut -d';' -f1)"
}
fora="1 FAIL resposta fora da validade"
servir resp db/index.txt -nmin 600; ok "relogio certo passa" "$(relogio 0 0)" "0 PROVA ocsp1"
ok "thisUpdate depois da medicao" "$(relogio -120 0)" "$fora"
ok "medicao depois de agora" "$(relogio 60 0)" "$fora"
ok "medicao de mais de 1 h" "$(relogio 0 4000)" "$fora"
servir resp db/index.txt -nmin 1; ok "nextUpdate vencido na conferencia" "$(relogio 0 100)" "$fora"
# shellcheck disable=SC2016 # $ e do comando falso
falso date '[[ "$1" != -d ]] || { echo ontem; exit; }; exec /usr/bin/date "$@"'
ok "conversao de data invalida" "$(PATH=/tmp/falso:$PATH sonda revoked) $(cat /tmp/s.out)" "1 FAIL resposta sem thisUpdate ou nextUpdate"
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
fim bateria
