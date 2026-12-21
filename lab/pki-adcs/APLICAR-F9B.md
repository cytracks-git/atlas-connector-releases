# F-9b: ADCS do lab como CA de empresa (CDP/AIA por HTTP + Online Responder)

Card `t_2237a278`. Escrita na CA do LAB (`Delinea Lab Issuing CA`, DC01,
vm 36962720), autorizada pelo H1, descartavel. Quem executa: o orquestrador, no
console do DC01 e no lin-app01, colando a saida de cada passo no card.
Nenhum segredo entra nem sai: so certificados publicos, CRL e URLs.

## 0. Baixar e conferir (DC01, PowerShell de administrador do dominio)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$b = "https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/lab/missao-100/lab/pki-adcs"
mkdir C:\m100-f9b -Force | Out-Null; cd C:\m100-f9b
foreach ($f in "adcs-empresa-v1.ps1","adcs-empresa-desfazer-v1.ps1","sondar-adcs-v1.ps1") { Invoke-WebRequest -UseBasicParsing "$b/$f" -OutFile $f }
Get-FileHash -Algorithm SHA256 *.ps1 | Format-Table Hash, Path -AutoSize
```

Os hashes tem de bater com `lab/SHA256SUMS`. Divergiu: parar.

## 1. Linha de base, somente leitura (DC01)

`powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 > 1-base.txt; type 1-base.txt`

Esperado (o achado de 21/12): CDP/AIA so com caminho local, sem OCSP.

## 2. Publicar (DC01)

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v1.ps1 -Acao Publicar > 2-publicar.txt; echo "rc=$LASTEXITCODE"; type 2-publicar.txt`

Esperado: rc=0. Linhas-chave: `NEG-antes PASS` (controle negativo: leaf
ANTES sem URL), `REG-* PASS` (gravado e relido), `CDP-depois`, `AIA-depois` e
`OCSPURL-depois PASS` (leaf DEPOIS com as URLs, baixadas por HTTP e iguais ao
arquivo/CA), `OCSP-ASSINA PASS` (responder com certificado de assinatura).
rc=3: alguma linha NAO_MEDIDO, ler o detalhe (ex.: `FW-80`). Rerun e seguro:
o script e idempotente e nao reescreve o que ja esta certo.

## 3. Leaf de teste (DC01)

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v1.ps1 -Acao EmitirTeste > 3-emitir.txt; echo "rc=$LASTEXITCODE"; type 3-emitir.txt`

Anotar o `sha256 da CA` impresso.

## 4. Cliente Linux ANTES da revogacao (lin-app01)

```bash
mkdir -p ~/m100-f9b && cd ~/m100-f9b
curl -fsSLO https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/lab/missao-100/lab/pki-adcs/sonda-pki.sh
sha256sum sonda-pki.sh   # bater com lab/SHA256SUMS
for f in ca-pem.cer leaf-antes-pem.cer leaf-depois-pem.cer leaf-revogar-pem.cer; do curl -fsS -o "$f" "http://dc01.delinea.lab/CertEnroll/m100-f9b/$f"; done
openssl x509 -in ca-pem.cer -noout -fingerprint -sha256   # TEM de ser o sha256 da CA do passo 3
bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --leaf leaf-antes-pem.cer --esperado good; echo "rc=$?"     # NEGATIVO: CRL NA, OCSP NA
bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --leaf leaf-depois-pem.cer --esperado good; echo "rc=$?"    # POSITIVO: CRL/OCSP PASS, rc=0
bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --leaf leaf-revogar-pem.cer --esperado good; echo "rc=$?"   # rc=0
bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --leaf leaf-revogar-pem.cer --esperado revoked; echo "rc=$?" # NEGATIVO da sonda: rc=1
```

A CA e raiz e emissora (uma camada): sem `--intermediarias`.

## 5. Revogar (DC01) e cliente Linux DEPOIS

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v1.ps1 -Acao Revogar > 5-revogar.txt; echo "rc=$LASTEXITCODE"; type 5-revogar.txt`

Esperado: `REVOGA PASS`, `CRL-revogado PASS` (serial na CRL baixada por
HTTP), `WIN-REVOG-revogado PASS`. Depois, no lin-app01:

```bash
bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --leaf leaf-revogar-pem.cer --esperado revoked; echo "rc=$?" # CRL e OCSP = revoked, rc=0
bash sonda-pki.sh --ca ADCS --raiz ca-pem.cer --leaf leaf-revogar-pem.cer --esperado good; echo "rc=$?"    # NEGATIVO: rc=1
```

OCSP ainda `good`: o responder rele a CRL a cada 1 min (RefreshTimeOut);
esperar 2 min e repetir. Continuou `good`: e FAIL, colar a saida.

## 6. F-9 (A), somente leitura (DC01)

`powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 -Leaf C:\ProgramData\atlas-m100-f9b\leaf-revogar.cer > 6-sondar.txt; type 6-sondar.txt`

## Rollback

`powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v1.ps1 > 9-desfazer.txt; echo "rc=$LASTEXITCODE"; type 9-desfazer.txt`

Desfaz so o que o `estado.json` registra como feito pelo F-9b: revoga os leafs
de teste (motivo 5), restaura `CRLPublicationURLs`/`CACertPublicationURLs`
originais, apaga a configuracao de revogacao (e desconfigura o Online
Responder, se foi o F-9b que configurou), apaga o certificado de assinatura
OCSP, tira os templates publicados e a ACE do DC01$ no `OCSPResponseSigning`,
desfaz o diretorio virtual e o `allowDoubleEscaping`, apaga o `.crt` da CA e a
pasta `m100-f9b`, reinicia CertSvc e publica a CRL. Conferir com o passo 1
(volta a so caminho local). `-ManterLeafs` pula a revogacao dos leafs.

Fallback manual do registro da CA, se o script falhar:
`reg import C:\ProgramData\atlas-m100-f9b\backup-ca-config.reg`, depois
`Restart-Service CertSvc` e `certutil -crl`. Certificado emitido nao se
"desemite": a volta dele e a revogacao.

## O que NAO esta medido antes do console

O teste offline (`testar-adcs-empresa-v1.sh`, no repo privado) cobre parser,
ASCII e as funcoes puras (merge idempotente das URLs, leitura DER de
CDP/AIA/OCSP/CRL contra o openssl, URL de empresa), com 11 mutantes mortos.
NAO cobre nada de Windows: certutil, certreq, IIS/appcmd, dsacls, COM do
Online Responder (`CertAdm.OCSPAdmin`) e PowerShell 5.1. Isso so o console mede.
