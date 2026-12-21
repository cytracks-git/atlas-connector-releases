#!/usr/bin/env bash
# sonda-pki.sh — mede, POR EFEITO, o que uma CA prove ao certificado que emitiu.
#
# Missao 100, card F-9 (t_d24195d1). Uma sonda so para as quatro CAs (ADCS,
# CA local, AWS PCA, Let's Encrypt/Pebble). Ela recebe o certificado emitido
# e a raiz em que o cliente confia, e responde quatro perguntas:
#
#   CADEIA     o leaf fecha ate a raiz confiada? (openssl verify, sem
#              -partial_chain; intermediarias entram como NAO confiaveis)
#   CRL        o leaf aponta CRL? a CRL baixa PELO NOME, tem assinatura valida
#              do emissor, esta na validade e diz do serial o que se espera?
#   OCSP       o leaf aponta OCSP? o responder responde PELO NOME, com resposta
#              assinada e verificada, e o status e o que se espera?
#   REVOGACAO  o estado observado (CRL e/ou OCSP) bate com --esperado?
#
# Estados por linha: PASS, FAIL, NA (a CA nao prove; a linha cola a prova lida
# do proprio certificado, ex.: a extensao ausente) e NAO_MEDIDO (a CA prove,
# mas a sonda nao mediu, ex.: URL ldap://). NA so sai de evidencia lida do
# certificado, nunca de suposicao sobre o fornecedor.
#
# AMBIENTE DE EMPRESA: URL de CRL/OCSP com IP cru e FAIL. O cliente de verdade
# resolve nome; a sonda resolve pelo DNS do proprio container (getent) e
# registra o endereco obtido.
#
# rc: 0 = so PASS/NA; 1 = algum FAIL; 2 = uso; 3 = sem FAIL, mas com NAO_MEDIDO.
#
# --exigir crl,ocsp (F-9d, t_9addd02e; revisao F-9c item 5): cada canal pedido
# TEM de ser lido (estado good|revoked do MESMO serial do leaf, CRL assinada
# pelo emissor, resposta OCSP verificada). NA, NAO_MEDIDO ou leitura falha num
# canal exigido nao e PASS nem "diferenca de status". Com --exigir o rc muda:
#   0 = canais exigidos lidos, concordam entre si e com --esperado;
#   1 = SO status: tudo lido e verificado, os canais concordam entre si e o
#       status e o OPOSTO de --esperado (a inversao do controle negativo);
#   4 = leitura/transporte/cadeia/NA/divergencia entre canais: o controle
#       nao vale (nem PASS nem FAIL de status).
#
# Uso:
#   sonda-pki.sh --ca NOME --raiz raiz.pem [--intermediarias inter.pem] \
#                --leaf leaf.pem --esperado good|revoked [--exigir crl,ocsp]
# Requisitos: bash, openssl 3, curl, getent, GNU date. Nenhum segredo entra
# nem sai: so certificados publicos, CRL e resposta OCSP.
set -uo pipefail

CA="" RAIZ="" INTER="" LEAF="" ESPERADO="" EXIGIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ca) CA="$2"; shift 2 ;;
    --raiz) RAIZ="$2"; shift 2 ;;
    --intermediarias) INTER="$2"; shift 2 ;;
    --leaf) LEAF="$2"; shift 2 ;;
    --esperado) ESPERADO="$2"; shift 2 ;;
    --exigir) EXIGIR="$2"; shift 2 ;;
    *) echo "uso: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$CA" && -s "$RAIZ" && -s "$LEAF" ]] || { echo "uso: --ca, --raiz e --leaf obrigatorios" >&2; exit 2; }
[[ "$ESPERADO" == good || "$ESPERADO" == revoked ]] || { echo "uso: --esperado good|revoked" >&2; exit 2; }
[[ -z "$INTER" || -s "$INTER" ]] || { echo "uso: --intermediarias nao existe: $INTER" >&2; exit 2; }
case "$EXIGIR" in ''|crl|ocsp|crl,ocsp|ocsp,crl) : ;; *) echo "uso: --exigir crl|ocsp|crl,ocsp" >&2; exit 2 ;; esac
exige_crl=0 exige_ocsp=0
[[ ",$EXIGIR," == *,crl,* ]] && exige_crl=1
[[ ",$EXIGIR," == *,ocsp,* ]] && exige_ocsp=1

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
n_fail=0 n_nm=0
# Por metodo de revogacao: quantas linhas FAIL e NAO_MEDIDO cada um deu. O
# agregado REVOGACAO le isso, e nao so o ultimo estado lido (revisao 1: OCSP
# fora do ar dava OCSP FAIL e, na linha seguinte, REVOGACAO PASS).
crl_fail=0 crl_nm=0 ocsp_fail=0 ocsp_nm=0
# FAIL de STATUS (lido, verificado, status diferente do esperado) contado a
# parte: e o unico FAIL que o --exigir aceita como inversao valida (rc=1).
crl_fail_status=0 ocsp_fail_status=0
linha() { # CAP ESTADO detalhe
  printf '%-10s %-10s %s\n' "$1" "$2" "$3"
  case "$2" in FAIL) n_fail=$((n_fail + 1)) ;; NAO_MEDIDO) n_nm=$((n_nm + 1)) ;; esac
  case "$1:$2" in
    CRL:FAIL) crl_fail=$((crl_fail + 1)) ;; CRL:NAO_MEDIDO) crl_nm=$((crl_nm + 1)) ;;
    OCSP:FAIL) ocsp_fail=$((ocsp_fail + 1)) ;; OCSP:NAO_MEDIDO) ocsp_nm=$((ocsp_nm + 1)) ;;
  esac
}

cat "$RAIZ" > "$T/confianca.pem"
cat "$RAIZ" ${INTER:+"$INTER"} > "$T/todas.pem"
serial="$(openssl x509 -in "$LEAF" -noout -serial | cut -d= -f2)"
emissor="$(openssl x509 -in "$LEAF" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//')"
echo "# sonda-pki ca=$CA medido_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) openssl=\"$(openssl version | cut -d' ' -f1-2)\""
echo "# leaf subject=$(openssl x509 -in "$LEAF" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
echo "# leaf issuer=$emissor serial=$serial"
echo "# leaf sha256=$(openssl x509 -in "$LEAF" -noout -fingerprint -sha256 | cut -d= -f2)"
echo "# leaf validade: $(openssl x509 -in "$LEAF" -noout -startdate | cut -d= -f2) ate $(openssl x509 -in "$LEAF" -noout -enddate | cut -d= -f2)"
# --raiz pode ser UM certificado ou um PACOTE (ex.: o ca-bundle do sistema).
# `openssl x509` so le o primeiro do arquivo; rotular esse primeiro como "a
# raiz confiada" mentia num pacote (revisao 1: cabecalho dizia ACCVRAIZ1 e a
# cadeia ancorava em ISRG Root X2). Num pacote, o cabecalho diz so o que e o
# arquivo; a ancora REAL sai da cadeia verificada, na linha "# ancora usada".
n_raiz="$(grep -c 'BEGIN CERTIFICATE' "$RAIZ")"
if [[ "$n_raiz" -eq 1 ]]; then
  echo "# confianca: 1 certificado subject=$(openssl x509 -in "$RAIZ" -noout -subject -nameopt RFC2253 | sed 's/^subject=//') sha256=$(openssl x509 -in "$RAIZ" -noout -fingerprint -sha256 | cut -d= -f2)"
else
  echo "# confianca: pacote de $n_raiz certificados ($(basename "$RAIZ")); ancora real na linha '# ancora usada'"
fi
echo "# esperado=$ESPERADO"

# O certificado emissor do leaf: o do pacote cujo subject e o issuer do leaf.
emissor_pem=""
awk -v d="$T" '/BEGIN CERT/{n++} n{print > (d "/c" n ".pem")}' "$T/todas.pem"
for c in "$T"/c*.pem; do
  [[ -s "$c" ]] || continue
  s="$(openssl x509 -in "$c" -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject=//')"
  [[ "$s" == "$emissor" ]] && { emissor_pem="$c"; break; }
done

# FRONTEIRA DE CONFIANCA (mutante medido 20/12): `openssl crl -CAfile` e
# `openssl ocsp -CAfile` tratam TODO o arquivo como ancora. Com raiz+inter no
# mesmo -CAfile, uma intermediaria que NAO fecha ate a raiz confiada validava a
# CRL ("verify OK") com a ancora errada. Agora: a CRL so verifica contra o
# emissor, e o emissor so vale se fechar ate a raiz confiada; o OCSP recebe a
# raiz em -CAfile e as intermediarias em -verify_other (nao confiaveis).
emissor_confiavel=0
if [[ -n "$emissor_pem" ]] && openssl verify -CAfile "$T/confianca.pem" ${INTER:+-untrusted "$INTER"} \
  "$emissor_pem" >/dev/null 2>&1; then
  emissor_confiavel=1
fi

# ── CADEIA ───────────────────────────────────────────────────────────────
verif="$(openssl verify -show_chain -CAfile "$T/confianca.pem" ${INTER:+-untrusted "$INTER"} "$LEAF" 2>&1)"
if printf '%s\n' "$verif" | grep -q ": OK$"; then
  prof="$(printf '%s\n' "$verif" | grep -c '^depth=')"
  linha CADEIA PASS "openssl verify OK, $prof niveis: $(printf '%s\n' "$verif" | grep '^depth=' | tr '\n' ';')"
  # A ancora e o nivel mais fundo da cadeia que o verify aceitou.
  echo "# ancora usada: $(printf '%s\n' "$verif" | grep '^depth=' | tail -1 | sed -E 's/^depth=[0-9]+: //')"
else
  linha CADEIA FAIL "openssl verify: $(printf '%s\n' "$verif" | grep -m1 -iE 'error|fail' || printf '%s\n' "$verif" | head -1)"
fi

# Host de uma URL; IP cru reprova (ambiente de empresa resolve por nome).
host_da_url() { printf '%s' "$1" | sed -E 's#^[a-zA-Z]+://(\[[^]]*\]|[^/:]+).*#\1#'; }
por_nome() { # URL -> rc 0 se o host e nome e resolve; imprime o detalhe
  local h ips; h="$(host_da_url "$1")"
  if [[ "$h" =~ ^[0-9.]+$ || "$h" == \[* ]]; then echo "host e IP cru ($h)"; return 1; fi
  ips="$(getent ahosts "$h" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ',' | sed 's/,$//')"
  [[ -n "$ips" ]] || { echo "nome $h nao resolve"; return 1; }
  echo "nome $h -> $ips"
}

# Extensoes presentes no leaf, pelo nome. E a prova de um NA: o OpenSSL 3
# imprime "No extensions in certificate" para `-ext <nome>` quando SO a
# extensao pedida falta, mesmo num leaf cheio de extensoes (medido 20/12), e
# essa frase, sozinha, contaria uma mentira na evidencia.
exts="$(openssl x509 -in "$LEAF" -noout -text | sed -n '/X509v3 extensions:/,/Signature Algorithm/p' \
  | grep -E '^ {12}[A-Za-z]' | sed -E 's/^ +//; s/: *critical//; s/: *$//' | paste -sd ';' -)"
echo "# leaf extensoes presentes: ${exts:-<nenhuma>}"

# ── CRL ──────────────────────────────────────────────────────────────────
crl_estado=""   # good|revoked observado pela CRL
ext_cdp="$(openssl x509 -in "$LEAF" -noout -ext crlDistributionPoints 2>&1)"
uris_cdp="$(printf '%s\n' "$ext_cdp" | sed -n 's/.*URI:\(.*\)$/\1/p')"
if [[ -z "$uris_cdp" ]]; then
  if printf '%s' "$exts" | grep -q 'CRL Distribution Points'; then
    linha CRL NAO_MEDIDO "leaf TEM CRL Distribution Points, mas sem URI legivel: $(printf '%s' "$ext_cdp" | tr '\n' ' ')"
  else
    linha CRL NA "leaf sem extensao CRL Distribution Points; presentes: ${exts:-<nenhuma>}"
  fi
else
  for u in $uris_cdp; do
    case "$u" in
      http://*|https://*) : ;;
      *) linha CRL NAO_MEDIDO "URI $u: esquema nao suportado pela sonda (so http/https)"; continue ;;
    esac
    if ! det="$(por_nome "$u")"; then linha CRL FAIL "URI $u: $det"; continue; fi
    if ! curl -fsS --max-time 15 -o "$T/crl.bin" "$u" 2>"$T/curl.err"; then
      linha CRL FAIL "URI $u ($det): download falhou: $(head -1 "$T/curl.err")"; continue
    fi
    fmt=DER; grep -q 'BEGIN X509 CRL' "$T/crl.bin" 2>/dev/null && fmt=PEM
    if [[ $emissor_confiavel -ne 1 ]]; then
      linha CRL FAIL "URI $u: o emissor '$emissor' nao fecha ate a raiz confiada; CRL nao pode ser validada"; continue
    fi
    if ! openssl crl -inform "$fmt" -in "$T/crl.bin" -CAfile "$emissor_pem" -noout -verify 2>"$T/crl.err"; then
      linha CRL FAIL "URI $u: assinatura da CRL nao verifica contra o emissor do leaf: $(head -1 "$T/crl.err")"; continue
    fi
    grep -q 'verify OK' "$T/crl.err" || { linha CRL FAIL "URI $u: openssl crl -verify sem 'verify OK'"; continue; }
    crl_iss="$(openssl crl -inform "$fmt" -in "$T/crl.bin" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//')"
    [[ "$crl_iss" == "$emissor" ]] || { linha CRL FAIL "URI $u: CRL emitida por '$crl_iss', leaf por '$emissor'"; continue; }
    prox="$(openssl crl -inform "$fmt" -in "$T/crl.bin" -noout -nextupdate | cut -d= -f2)"
    num="$(openssl crl -inform "$fmt" -in "$T/crl.bin" -noout -crlnumber 2>/dev/null | cut -d= -f2)"
    if [[ -n "$prox" && "$prox" != NONE ]] && (( $(date -d "$prox" +%s 2>/dev/null || echo 0) < $(date +%s) )); then
      linha CRL FAIL "URI $u: CRL vencida ou nextUpdate ilegivel ($prox)"; continue
    fi
    if openssl crl -inform "$fmt" -in "$T/crl.bin" -noout -text \
      | awk -v s="$serial" '$1=="Serial" && $2=="Number:" && toupper($3)==toupper(s){f=1} END{exit !f}'; then
      obs=revoked; else obs=good; fi
    crl_estado="$obs"
    if [[ "$obs" == "$ESPERADO" ]]; then
      linha CRL PASS "URI $u ($det): $fmt, verify OK, emissor confere, crlNumber=${num:-?}, nextUpdate=$prox, serial $serial -> $obs"
    else
      linha CRL FAIL "URI $u ($det): serial $serial -> $obs, esperado $ESPERADO (crlNumber=${num:-?})"
      crl_fail_status=$((crl_fail_status + 1))
    fi
  done
fi

# ── OCSP ─────────────────────────────────────────────────────────────────
ocsp_estado=""
uris_ocsp="$(openssl x509 -in "$LEAF" -noout -ocsp_uri 2>/dev/null)"
ext_aia="$(openssl x509 -in "$LEAF" -noout -ext authorityInfoAccess 2>&1)"
if [[ -z "$uris_ocsp" ]]; then
  if printf '%s' "$ext_aia" | grep -q 'OCSP'; then
    linha OCSP NAO_MEDIDO "AIA cita OCSP, mas sem URI legivel: $(printf '%s' "$ext_aia" | tr '\n' ' ')"
  else
    aia_resumo="$(printf '%s\n' "$ext_aia" | grep -E 'URI:' | sed -E 's/^ +//' | paste -sd ';' -)"
    linha OCSP NA "leaf sem URI OCSP no AIA; AIA do leaf: ${aia_resumo:-<extensao ausente>}; presentes: ${exts:-<nenhuma>}"
  fi
elif [[ -z "$emissor_pem" ]]; then
  linha OCSP FAIL "emissor '$emissor' nao esta no pacote raiz+intermediarias"
elif [[ $emissor_confiavel -ne 1 ]]; then
  linha OCSP FAIL "o emissor '$emissor' nao fecha ate a raiz confiada; resposta OCSP nao pode ser validada"
else
  for u in $uris_ocsp; do
    if ! det="$(por_nome "$u")"; then linha OCSP FAIL "URI $u: $det"; continue; fi
    out="$(openssl ocsp -issuer "$emissor_pem" -cert "$LEAF" -url "$u" -CAfile "$T/confianca.pem" \
      ${INTER:+-verify_other "$INTER"} -validity_period 300 -timeout 15 2>&1)"
    st="$(printf '%s\n' "$out" | sed -n "s#^$LEAF: \([a-z]*\).*#\1#p" | head -1)"
    if ! printf '%s\n' "$out" | grep -q '^Response verify OK'; then
      linha OCSP FAIL "URI $u ($det): resposta nao verificada: $(printf '%s\n' "$out" | grep -m1 -iE 'error|fail|verify' || printf '%s\n' "$out" | head -1)"
      continue
    fi
    ocsp_estado="$st"
    if [[ "$st" == "$ESPERADO" ]]; then
      linha OCSP PASS "URI $u ($det): Response verify OK, status $st"
    else
      linha OCSP FAIL "URI $u ($det): Response verify OK, status ${st:-<vazio>}, esperado $ESPERADO"
      [[ "$st" == good || "$st" == revoked ]] && ocsp_fail_status=$((ocsp_fail_status + 1))
    fi
  done
fi

# ── REVOGACAO (agregado do que o cliente consegue observar) ──────────────
# Rotulo de cada metodo: o estado lido, NA (o leaf nao aponta), NAO_MEDIDO
# (aponta por um meio que a sonda nao le) ou SEM_LEITURA (aponta, mas a
# leitura falhou; a linha do metodo ja deu FAIL).
# PASS so quando nenhuma linha CRL/OCSP deu FAIL, todo metodo que o leaf aponta
# teve estado lido (uma URI ldap:// nao lida ao lado de uma http lida nao
# impede) e o lido bate com --esperado. Canal mudo nao concorda com nada.
rotulo() { # estado uris n_fail n_nm
  if [[ -n "$1" ]]; then echo "$1"
  elif [[ -z "$2" && "$4" -eq 0 ]]; then echo NA
  elif [[ "$3" -eq 0 && "$4" -gt 0 ]]; then echo NAO_MEDIDO
  else echo SEM_LEITURA; fi
}
rot_crl="$(rotulo "$crl_estado" "$uris_cdp" "$crl_fail" "$crl_nm")"
rot_ocsp="$(rotulo "$ocsp_estado" "$uris_ocsp" "$ocsp_fail" "$ocsp_nm")"
det_rev="esperado $ESPERADO; CRL=$rot_crl OCSP=$rot_ocsp; serial $serial"
rc_exigir=""
if [[ -n "$EXIGIR" ]]; then
  # Canais exigidos: cada um TEM de ter estado lido (good|revoked).
  faltam=""
  (( exige_crl )) && [[ "$rot_crl" != good && "$rot_crl" != revoked ]] && faltam="$faltam CRL=$rot_crl"
  (( exige_ocsp )) && [[ "$rot_ocsp" != good && "$rot_ocsp" != revoked ]] && faltam="$faltam OCSP=$rot_ocsp"
  lidos=""
  (( exige_crl )) && lidos="$lidos $rot_crl"
  (( exige_ocsp )) && lidos="$lidos $rot_ocsp"
  unicos="$(printf '%s\n' $lidos | sort -u | paste -sd, -)"
  outras_falhas=$(( n_fail - crl_fail_status - ocsp_fail_status ))
  if [[ -n "$faltam" ]]; then
    linha REVOGACAO FAIL "$det_rev; motivo=LEITURA: canal exigido sem estado lido:$faltam (exigido: $EXIGIR)"; rc_exigir=4
  elif (( outras_falhas > 0 )); then
    linha REVOGACAO FAIL "$det_rev; motivo=OUTRA: $outras_falhas linha(s) FAIL que nao sao de status (cadeia, transporte, assinatura)"; rc_exigir=4
  elif [[ "$unicos" == *,* ]]; then
    linha REVOGACAO FAIL "$det_rev; motivo=DIVERGENCIA: os canais exigidos discordam entre si"; rc_exigir=4
  elif [[ "$unicos" == "$ESPERADO" ]]; then
    linha REVOGACAO PASS "$det_rev; canais exigidos ($EXIGIR) lidos e concordes"; rc_exigir=0
  else
    linha REVOGACAO FAIL "$det_rev; motivo=STATUS: canais exigidos ($EXIGIR) lidos, concordes e $unicos"; rc_exigir=1
  fi
elif (( crl_fail + ocsp_fail > 0 )); then
  linha REVOGACAO FAIL "$det_rev; metodo com FAIL (CRL=$crl_fail OCSP=$ocsp_fail linhas)"
elif [[ "$rot_crl" == NA && "$rot_ocsp" == NA ]]; then
  linha REVOGACAO NA "a CA nao publica estado de revogacao ao cliente (leaf sem CRL DP e sem OCSP)"
elif [[ "$rot_crl" == NAO_MEDIDO || "$rot_ocsp" == NAO_MEDIDO ]]; then
  linha REVOGACAO NAO_MEDIDO "$det_rev; metodo apontado e nao lido pela sonda"
elif [[ "$rot_crl" =~ ^(NA|$ESPERADO)$ && "$rot_ocsp" =~ ^(NA|$ESPERADO)$ ]]; then
  linha REVOGACAO PASS "$det_rev"
else
  linha REVOGACAO FAIL "$det_rev"
fi

echo "# resumo ca=$CA fail=$n_fail nao_medido=$n_nm${EXIGIR:+ exigir=$EXIGIR rc_exigir=$rc_exigir}"
if [[ -n "$rc_exigir" ]]; then
  (( rc_exigir == 0 && n_nm > 0 )) && exit 3
  exit "$rc_exigir"
fi
(( n_fail > 0 )) && exit 1
(( n_nm > 0 )) && exit 3
exit 0
