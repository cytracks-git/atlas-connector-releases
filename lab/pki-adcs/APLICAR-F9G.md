# APLICAR-F9G - ADCS do lab: CDP/AIA por HTTP, CRL delta desligada (escopo minimo)

Card F-9g `t_b1cfc2d9`. Substitui o F-9b/F-9d: os scripts v2 levaram **NO-GO** do
CISO (F-9e `t_498a8d6d`, parecer 16170) e **nao devem ser rodados**, nem o
desfazer v2. **Este roteiro so roda depois da revisao independente e do re-gate
CISO do v3.** Quem roda: o orquestrador, no console do DC01 (PowerShell como
administrador) e no lin-app01. Cole a saida inteira de cada passo no card.

## O que o v3 faz, e so isso

1. `certutil -setreg CA\CRLPublicationURLs` e `CA\CACertPublicationURLs`: mantem as
   entradas que existem, na ordem, e acrescenta uma entrada http cada:
   - CDP `2:http://dc01.delinea.lab/CertEnroll/%3%8.crl`
   - AIA `2:http://dc01.delinea.lab/CertEnroll/%1_%3%4.crt`
2. `certutil -setreg CA\CRLDeltaPeriodUnits 0`: CRL delta desligada. O CDP nao usa
   `%9`, entao nenhum nome publicado tem `+`. O filtro do IIS nao e lido nem alterado.
3. Restart do CertSvc so se um dos tres valores mudou. Depois, `certutil -crl`.
4. `.crl` e `.crt` em `%SystemRoot%\System32\CertSrv\CertEnroll`, e so se o vdir
   `Default Web Site/CertEnroll` ja aponta para essa pasta. Se o arquivo ja existe
   igual, nada e escrito. Se existe diferente e nao foi criado pelo v3, FAIL e nada
   sobrescrito.
5. Leaf de teste com o template `WebServer`, que tem de estar publicado; o v3 nao
   publica template. A chave nasce so em memoria. O script confere CDP/AIA no
   proprio certificado, revoga e confere a CRL por HTTP com o MESMO serial.
6. Rollback (`adcs-empresa-desfazer-v3.ps1`): volta cada um dos tres valores ao
   original salvo, se o valor atual ainda e o que o v3 gravou. Apaga so `.crl`/`.crt`
   criados pelo v3 e ainda intactos.

**Fora do escopo, e o v3 nao toca:** AD (Configuration, templates, ACL),
publicar ou retirar template, instalar ou remover funcao, `-DeleteKey`, cache ou
`chain\*`, `requestFiltering`, criar vdir.

**OCSP: NAO CONFIGURADO.** Fica assim ate o H1 decidir sobre a concessao de
Enroll no template `OCSPResponseSigning`. Essa decisao e dele, fora do script.

## Passo 0 - copiar e conferir (DC01)

Baixe `adcs-empresa-v3.ps1` e `adcs-empresa-desfazer-v3.ps1` da rama
`lab/missao-100` de `atlas-connector-releases` (`lab/pki-adcs/`) para a mesma pasta,
por exemplo `C:\m100\f9g`. Depois rode:

```powershell
Get-FileHash -Algorithm SHA256 C:\m100\f9g\*.ps1
```

Os dois hashes TEM de bater com `lab/SHA256SUMS` no SHA aprovado. Se divergir, pare.

## Passo 1 - so leitura (DC01)

```powershell
cd C:\m100\f9g
certutil -ca.cert ca.cer
(Get-FileHash -Algorithm SHA256 ca.cer).Hash
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Estado -CaSha256 <hash acima>
```

Este passo nao escreve nada. Pare e cole no card se aparecer qualquer linha
`# trava (informativo):` ou `# pre-config (informativo):`. Exemplos: CA com URL
http alheia, vdir ausente ou em outra pasta, pasta `atlas-m100-f9b` do v2.

## Passo 2 - Publicar (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Publicar -CaSha256 <hash>
echo "rc=$LASTEXITCODE"
```

Esperado: `rc=3`, com todas as linhas PASS e uma so `NAO_MEDIDO OCSP`.
Se der `rc=2` (RECUSADO), nada foi escrito. Um rerun do Publicar nao escreve nem
reinicia nada.

## Passo 3 - EmitirTeste (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao EmitirTeste -CaSha256 <hash>
```

Esperado: `rc=0` com `LEAF`, `LEAF-URLS`, `HTTP-AIA-LEAF` e `CRL-ANTES` (good) em
PASS. O PEM impresso no fim e o leaf de teste, publico. Salve-o no lin-app01 como
`leaf.pem`. Gere a raiz em PEM no DC01 com `certutil -encode ca.cer raiz.pem` e
copie para o lin-app01.

## Passo 4 - sonda antes da revogacao (lin-app01)

```bash
bash sonda-pki.sh --ca adcs --raiz raiz.pem --leaf leaf.pem --esperado good --exigir crl; echo rc=$?
```

## Passo 5 - Revogar (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Revogar -CaSha256 <hash>
```

Esperado: `rc=0` com `REVOGA`, `HTTP-CRL` e `CRL-DEPOIS` (revoked, mesmo serial) em PASS.

## Passo 6 - sonda depois da revogacao (lin-app01)

```bash
bash sonda-pki.sh --ca adcs --raiz raiz.pem --leaf leaf.pem --esperado revoked --exigir crl; echo rc=$?
```

## Rollback (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v3.ps1 -CaSha256 <hash>
```

O rollback restaura so o que o v3 mudou. Valor alterado por terceiro depois do v3
fica como esta e sai como FAIL. O leaf revogado fica no banco da CA como trilha.
`C:\ProgramData\atlas-m100-f9g\estado.json` fica, com `desfeito_utc`.

## NAO MEDIDO ate o console

- Todo o comportamento Windows: `certutil -setreg/-getcrl/-crl/-revoke`, `certreq
  -submit`, `appcmd list vdir`, ICertView e PowerShell 5.1. Inclui a serializacao
  JSON do 5.1: o script rele o estado e recusa antes de mutar se a lista nao
  voltar plana.
- Se o ADCS codifica o espaco do nome da CA como `%20` no CDP/AIA. Se nao
  codificar, `LEAF-URLS` sai FAIL, visivel.
- `RSACng(2048)` efemero com `CertificateRequest` no .NET Framework do DC01.
- Porta 80 do DC01 vista do lin-app01: a sonda mede.
