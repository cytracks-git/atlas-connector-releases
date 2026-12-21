# F-9b/F-9d: ADCS do lab como CA de empresa (CDP/AIA por HTTP + Online Responder)

Cards `t_2237a278` (F-9b) e `t_9addd02e` (F-9d, correcao dos 5 bloqueantes da
revisao F-9c `t_f16d83ef`). Escrita SO na CA do LAB (`Delinea Lab Issuing CA`,
DC01, delinea.lab, vm 36962720), autorizada pelo H1, descartavel. Quem executa:
o orquestrador, no console do DC01 e no lin-app01, colando a saida de cada
passo no card. Nenhum segredo entra nem sai. **So depois de PASSA da revisao
independente e do CISO (F-9e) sobre o commit que voce vai baixar.**

## 0. Baixar PELO COMMIT REVISADO e conferir (DC01, PowerShell de administrador do dominio)

`$c` = SHA do commit publico que recebeu PASSA (nunca a rama, que muda).

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$c = "<SHA do commit revisado>"
$b = "https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/$c/lab"
mkdir C:\m100-f9b -Force | Out-Null; cd C:\m100-f9b
Invoke-WebRequest -UseBasicParsing "$b/SHA256SUMS" -OutFile SHA256SUMS
foreach ($f in "adcs-empresa-v2.ps1","adcs-empresa-desfazer-v2.ps1","sondar-adcs-v1.ps1") { Invoke-WebRequest -UseBasicParsing "$b/pki-adcs/$f" -OutFile $f }
foreach ($f in "adcs-empresa-v2.ps1","adcs-empresa-desfazer-v2.ps1","sondar-adcs-v1.ps1") {
  $esp = ((Select-String -Path SHA256SUMS -Pattern ("  pki-adcs/" + $f + "$")).Line -split " ")[0]
  $tem = (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower()
  if ($esp -ne $tem) { "DIVERGIU $f : PARAR"; break } else { "ok $f $tem" }
}
```

Os dois `.ps1` de escrita ficam na MESMA pasta: o desfazer carrega as funcoes
do `adcs-empresa-v2.ps1`.

## 1. Linha de base, somente leitura (DC01)

`powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 > 1-base.txt; type 1-base.txt`

Esperado (o achado de 21/12): CDP/AIA so com caminho local, sem OCSP. Anotar
`CA sha256=` (e a ancora de TODOS os passos de escrita: `-CaSha256`).

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v2.ps1 -Acao Estado -CaSha256 <sha256> > 1b-estado.txt; type 1b-estado.txt`

Esperado: nenhuma linha `# trava (informativo):`. Havendo, PARAR: e o que a
trava recusaria no passo 2.

## 2. Publicar (DC01)

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v2.ps1 -Acao Publicar -CaSha256 <sha256> > 2-publicar.txt; echo "rc=$LASTEXITCODE"; type 2-publicar.txt`

Esperado: rc=0. Linhas-chave: `# alvo conferido`, `NEG-antes PASS` (leaf
ANTES sem URL; invalido para ANTES de alterar a CA), `REG-* PASS`,
`ACL-OCSP PASS ... so Enroll`, `CDP-depois`, `AIA-depois` e `OCSPURL-depois
PASS`, `OCSP-ASSINA PASS`. rc=2 com `RECUSADO ALVO`: a trava recusou, NADA foi
escrito; colar a saida. rc=3: ler o `NAO_MEDIDO` (ex.: `FW-80`).

Rerun e seguro e deve mostrar: `leaf ... reaproveitado (sem nova emissao)`,
`REG-* ja configurado, sem escrita` e `CERTSVC PASS ... NAO reiniciado`.

## 3. Leaf de teste (DC01)

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v2.ps1 -Acao EmitirTeste -CaSha256 <sha256> > 3-emitir.txt; echo "rc=$LASTEXITCODE"; type 3-emitir.txt`

Rerun reaproveita o mesmo leaf (mesmo serial). Anotar o `sha256 da CA` impresso.

## 4. Cliente Linux ANTES da revogacao (lin-app01)

```bash
mkdir -p ~/m100-f9b && cd ~/m100-f9b
c="<SHA do commit revisado>"
curl -fsSLO "https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/$c/lab/pki-adcs/sonda-pki.sh"
curl -fsSL "https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/$c/lab/SHA256SUMS" | grep ' pki-adcs/sonda-pki.sh$' | sed 's# pki-adcs/# #' | sha256sum -c - || echo PARAR
for f in ca-pem.cer leaf-antes-pem.cer leaf-depois-pem.cer leaf-revogar-pem.cer; do curl -fsS -o "$f" "http://dc01.delinea.lab/CertEnroll/m100-f9b/$f"; done
openssl x509 -in ca-pem.cer -noout -fingerprint -sha256   # TEM de ser o sha256 da CA do passo 1
S="bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --exigir crl,ocsp"
$S --leaf leaf-antes-pem.cer --esperado good; echo "rc=$?"      # NEGATIVO: CRL NA e OCSP NA, motivo=LEITURA, rc=4
$S --leaf leaf-depois-pem.cer --esperado good; echo "rc=$?"     # POSITIVO: CRL e OCSP good, rc=0
$S --leaf leaf-revogar-pem.cer --esperado good; echo "rc=$?"    # rc=0
$S --leaf leaf-revogar-pem.cer --esperado revoked; echo "rc=$?" # INVERSAO: motivo=STATUS, rc=1
```

Com `--exigir crl,ocsp`: rc=0 so com CRL E OCSP lidos para o MESMO serial e
iguais ao esperado; rc=1 so por STATUS (os dois lidos, concordes e opostos);
rc=4 e leitura/transporte/NA/divergencia: o controle NAO vale (inversao com
rc=4 nao prova nada). A CA e raiz e emissora (uma camada): sem `--intermediarias`.

## 5. Revogar (DC01) e cliente Linux DEPOIS

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v2.ps1 -Acao Revogar -CaSha256 <sha256> > 5-revogar.txt; echo "rc=$LASTEXITCODE"; type 5-revogar.txt`

Esperado: `REVOGA PASS ... Disposition=21`, `CRL-revogado PASS` (serial na CRL
baixada por HTTP), `WIN-REVOG-revogado PASS`. Rerun nao revoga de novo nem
republica a CRL. Depois, no lin-app01:

```bash
$S --leaf leaf-revogar-pem.cer --esperado revoked; echo "rc=$?" # CRL e OCSP = revoked, rc=0
$S --leaf leaf-revogar-pem.cer --esperado good; echo "rc=$?"    # INVERSAO: motivo=STATUS, rc=1
```

`motivo=DIVERGENCIA` (CRL revoked, OCSP good): o responder rele a CRL a cada
1 min; esperar 2 min e repetir. Continuou: e FAIL, colar a saida.

## 6. F-9 (A), somente leitura (DC01)

`powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 -Leaf C:\ProgramData\atlas-m100-f9b\leaf-revogar.cer > 6-sondar.txt; type 6-sondar.txt`

## Rollback

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v2.ps1 -CaSha256 <sha256> > 9-desfazer.txt; echo "rc=$LASTEXITCODE"; type 9-desfazer.txt`

Desfaz SO o que tem dono no `estado.json` e SO se o atual ainda e o que o
script gravou (mudou fora dele: FAIL e preserva). Ver o cabecalho do script
para os 12 passos. rc=1: o `estado.json` fica e o rerun retoma do passo que
faltou. `-ManterLeafs` pula a revogacao dos leafs. Fallback manual do registro
da CA: `reg import C:\ProgramData\atlas-m100-f9b\backup-ca-config.reg`,
`Restart-Service CertSvc` e `certutil -crl`. Certificado emitido nao se
"desemite": a volta dele e a revogacao.

## O que NAO esta medido antes do console

Prova offline em Docker, uid nao-root, sem rede: `testar-adcs-empresa-v2.sh`
(parser real, ASCII, 94 casos com oraculo openssl e sistema de arquivos real,
31 mutantes) e `testar-sonda.sh` (16 casos com CA, CRL e responder OCSP reais
do openssl, e `--mutantes`). NAO cobre nada de Windows: certutil, certreq,
ICertView (`CertificateAuthority.View`), IIS/appcmd, ACL de AD
(`ActiveDirectoryAccessRule`), COM do Online Responder e PowerShell 5.1. Isso
so o console mede.
