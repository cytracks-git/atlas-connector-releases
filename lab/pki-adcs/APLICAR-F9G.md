# APLICAR-F9G - ADCS do lab: CDP/AIA por HTTP, CRL delta desligada (escopo minimo)

Card F-9g `t_b1cfc2d9`, **rodada 3 (v3.2)**. Substitui o F-9b/F-9d: os scripts v2
levaram **NO-GO** do CISO (F-9e `t_498a8d6d`, parecer 16170) e **nao devem ser
rodados**, nem o desfazer v2. A rodada 1 do v3 (publico `3bfed3fe`, privado
`64f064a4`) levou REPROVA do revisor (16178) e NO-GO do CISO (F-9i, 16176). A
rodada 2 (v3.1: publico `cfbf3d78`, privado `9fcf3719`) levou REPROVA do revisor
(16189) e BLOQUEIA do CISO (F-9k, 16184). As duas tambem **nao devem ser
rodadas**. **Este roteiro so roda depois da revisao independente e do re-gate
CISO do v3.2.** Quem roda: o orquestrador, no console do DC01 (PowerShell como
administrador) e no lin-app01.

## O que o v3.2 faz, e so isso

1. `certutil -setreg CA\CRLPublicationURLs` e `CA\CACertPublicationURLs`: mantem as
   entradas que existem, na ordem, e acrescenta uma entrada http cada:
   - CDP `2:http://dc01.delinea.lab/CertEnroll/%3%8.crl`
   - AIA `2:http://dc01.delinea.lab/CertEnroll/%1_%3%4.crt`
2. `certutil -setreg CA\CRLDeltaPeriodUnits 0`: CRL delta desligada. O CDP nao usa
   `%9`, entao nenhum nome publicado tem `+`. O filtro do IIS nao e lido nem alterado.
3. Restart do CertSvc so se um dos tres valores mudou (ou ficou pendente de rodada
   interrompida). Depois, `certutil -crl`.
4. `.crl` e `.crt` em `%SystemRoot%\System32\CertSrv\CertEnroll`, e so se o vdir
   `Default Web Site/CertEnroll` ja aponta para essa pasta. Se o arquivo ja existe
   igual, nada e escrito. Se existe diferente e nao foi criado pelo v3.2, FAIL e nada
   sobrescrito. Arquivo novo: criacao exclusiva; o dono so e registrado depois.
5. Leaf de teste com o template `WebServer`, que tem de estar publicado; o v3.2 nao
   publica template. A chave nasce so em memoria. O script confere CDP/AIA no
   proprio certificado, confere que a CRL servida por HTTP e a atual da CA, revoga e
   confere a CRL por HTTP com o MESMO serial.
6. Rollback (`adcs-empresa-desfazer-v3.ps1`): volta cada um dos tres valores ao
   original salvo, se o valor atual ainda e o que o v3.2 gravou com intencao
   registrada. **Nao apaga arquivo nenhum.**

**Fora do escopo, e o v3.2 nao toca:** AD (Configuration, templates, ACL),
publicar ou retirar template, instalar ou remover funcao, `-DeleteKey`, cache ou
`chain\*`, `requestFiltering`, criar vdir, **remover ou mudar entrada de publicacao
existente**.

**OCSP: NAO CONFIGURADO.** Fica assim ate o H1 decidir sobre a concessao de
Enroll no template `OCSPResponseSigning`. Essa decisao e dele, fora do script.

## O que mudou na rodada 2 (e por que pode RECUSAR no DC01)

- **Escrita so na pasta canonica.** `certutil -crl` publica em TODO destino com
  bit 1 (publicar) ou 64 (publicar delta). O v3.2 recusa antes de mutar, e de novo
  antes de cada `-crl` e de cada copia, se alguma entrada com esses bits apontar
  para fora de `...\CertSrv\CertEnroll` (ldap, UNC, outra pasta, subpasta).
  **A CA de empresa vem de fabrica com `79:ldap:///...CDP...` e
  `3:ldap:///...AIA...`, os dois com bit 1: nesse caso o Publicar sai `RECUSADO`
  (rc=2) sem escrever nada.** Tirar o bit 1/64 dessas entradas ou aceitar a escrita
  da CRL no AD Configuration e decisao do H1, fora deste script. O passo 1 mostra
  isso antes de qualquer escrita.
- Estado: `C:\ProgramData\atlas-m100-f9g` nasce com ACL so de Administradores e
  SYSTEM (sem heranca). Estado incompleto (menos ou mais de 3 valores, tipo errado,
  gravado que nao bate com o alvo recalculado) recusa.
- HTTP: um GET, sem seguir redirect; PASS so com status 200 lido da resposta.
- EmitirTeste/Revogar exigem a fase `publicado_utc` (Publicar concluido) e releem
  vdir e destinos; o leaf e relido do arquivo fixo e do banco da CA imediatamente
  antes do `-revoke`.
- Desfazer: plano inteiro validado antes da 1a escrita; journal no disco antes de
  cada `-setreg`; `desfeito_utc` so depois de restart e `certutil -crl`.

## O que mudou na rodada 3 (v3.2)

- **Dono do `estado.json`.** Pasta E arquivo de estado precisam de dono
  Administradores (S-1-5-32-544) ou SYSTEM. O dono e a ACL do arquivo sao
  conferidos a CADA gravacao do estado, logo depois da troca e antes de seguir
  (parecer F-9k 16184 item 3). Na primeira gravacao, isso acontece antes do 1o
  `-setreg`. Com outro dono, sai `FAIL ESTADO-ACL` e o script para; o rerun para
  na trava (`RECUSADO`). No
  Windows, o dono de um arquivo novo vem da politica "Proprietario padrao para
  objetos criados por membros do grupo Administradores". Nao foi medido qual
  valor o DC01 usa. Se o `FAIL ESTADO-ACL` aparecer, pare e cole no card. A pasta
  `C:\ProgramData\atlas-m100-f9g` so sai a mao, por decisao do H1.
- **Arquivo final sem desvio.** A CA escreve pelo nome do arquivo no `-crl` e no
  restart. Por isso a pasta `...\CertSrv\CertEnroll` nao pode ter NENHUMA entrada
  reparse point (symlink ou junction, mesmo pendurada). Alem disso, cada nome
  FINAL expandido das entradas com bit 1/64 (CRL base, CRL delta com `+` do bit
  64, que volta quando o rollback restaura a delta, e o `.crt`) e os nomes que o
  Publicar copia tem de estar ausentes ou ser arquivo regular: nem pasta, nem
  link, nem hardlink (parecer F-9k 16184 item 2). Nome com variavel fora de
  `%1 %3 %4 %8 %9` deixa o nome final ambiguo e recusa. Isso e conferido antes de
  configurar, antes do restart, antes do `-crl` e antes de cada copia. No
  desfazer, e conferido antes do 1o `-setreg` e antes do restart; a lista atual
  conferida contem toda entrada original que vai voltar (o estado exige
  gravado = original + a entrada http).
- **Saida sem DN, caminho ou URL crua.** Vale para trava, pre-config,
  `RECUSADO`, `FAIL` e `PASS`. Cada entrada de publicacao sai so com o tipo
  sanitizado (`1:ldap(escreve)`). Arquivo sai pelo nome. HTTP sai pelo nome
  esperado. Excecao do .NET sai so pelo tipo.
- **Desfazer.** O vdir e os destinos sao validados antes de qualquer `-setreg`.
  Com vdir ausente ou arquivo desviado, sai `RECUSADO`, sem escrita e sem
  restart. Os tres valores sao relidos juntos e comparados com o original antes
  do restart. A comparacao se repete depois do restart e do `-crl`, antes de
  `desfeito_utc`. Se qualquer um diferir, sai `FAIL DESFAZ-RELIDO`, o journal
  fica pendente e o rollback nao e declarado desfeito.

## Condicoes do CISO que o script NAO garante (o operador garante)

Do parecer 16176 item 2 (GO COM CONDICOES):

- **Pin da CA independente.** O `-CaSha256` nao pode vir so do proprio DC01 no
  passo 1. Antes do passo 2, compare o hash do passo 1 com o sha256 da raiz que o
  lin-app01 ja confia (`openssl x509 -in raiz.pem -outform DER | sha256sum`, com a
  `raiz.pem` obtida por canal que nao seja este roteiro). Divergiu: pare.
- **Janela sem emissao concorrente** durante os passos 2 a 5.
- **A CRL base atende os clientes existentes** com a delta desligada (nenhum
  cliente depende de Freshest CRL). NAO MEDIDO pelo script.

## Passo 0 - pasta de trabalho restrita, copiar e conferir (DC01)

A pasta de trabalho guarda os scripts e o `ca.cer` do passo 1 (este roteiro
escreve em disco; nao e zero escrita). Ela nasce so para Administradores e
SYSTEM, sem heranca (parecer F-9k 16184 item 1):

```powershell
New-Item -ItemType Directory C:\m100\f9g
icacls C:\m100\f9g /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
icacls C:\m100\f9g
```

A ultima linha tem de listar so `BUILTIN\Administrators` e `NT AUTHORITY\SYSTEM`.
Se a pasta ja existia, pare e confira a mao.

Baixe `adcs-empresa-v3.ps1` e `adcs-empresa-desfazer-v3.ps1` da rama
`lab/missao-100` de `atlas-connector-releases` (`lab/pki-adcs/`) para essa pasta.
Depois rode:

```powershell
Get-FileHash -Algorithm SHA256 C:\m100\f9g\*.ps1
```

Os dois hashes TEM de bater com `lab/SHA256SUMS` no SHA aprovado. Se divergir, pare.

## Passo 1 - so leitura (DC01)

```powershell
cd C:\m100\f9g
certutil -ca.cert ca.cer
(Get-FileHash -Algorithm SHA256 ca.cer).Hash
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Estado -CaSha256 <pin independente, conferido com o hash acima>
```

O script, neste passo, so le. O `certutil -ca.cert` acima grava `ca.cer` na pasta
de trabalho restrita do passo 0. A saida do script e sanitizada: cada entrada de
publicacao sai como `flags:tipo(escreve|so-ponteiro)`, sem caminho nem DN. No
card, cole so tipos, flags, fase e rc (linhas `PASS`/`FAIL`/`RECUSADO` e
`# ...`), nunca a saida bruta de `certutil`/`icacls`. Pare e cole no card se
aparecer qualquer linha `# trava (informativo):` ou `# pre-config (informativo):`,
ou qualquer entrada `ldap(escreve)`, `unc(escreve)`, `local-outra-pasta(escreve)`
ou `outro(escreve)`.

## Passo 2 - Publicar (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Publicar -CaSha256 <pin>
echo "rc=$LASTEXITCODE"
```

Esperado: `rc=3`, com todas as linhas PASS (inclusive `FASE`) e uma so
`NAO_MEDIDO OCSP`. Se der `rc=2` (RECUSADO), nada foi escrito. Um rerun do Publicar
nao grava registro nem reinicia o CertSvc, mas chama `certutil -crl` de novo
(republica nos destinos ja conferidos).

## Passo 3 - EmitirTeste (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao EmitirTeste -CaSha256 <pin>
```

Esperado: `rc=0` com `LEAF`, `LEAF-URLS`, `HTTP-AIA-LEAF`, `HTTP-CRL-ANTES` e
`CRL-ANTES` (good) em PASS. O PEM impresso no fim e o leaf de teste, publico.
Salve-o no lin-app01 como `leaf.pem`. Gere a raiz em PEM no DC01 com
`certutil -encode ca.cer raiz.pem` e copie para o lin-app01 (e a raiz que o
lin-app01 ja confia que serve de pin; nao a substitua por esta sem conferir).

## Passo 4 - sonda antes da revogacao (lin-app01)

```bash
bash sonda-pki.sh --ca adcs --raiz raiz.pem --leaf leaf.pem --esperado good --exigir crl; echo rc=$?
```

## Passo 5 - Revogar (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Revogar -CaSha256 <pin>
```

Esperado: `rc=0` com `REVOGA`, `HTTP-CRL` e `CRL-DEPOIS` (revoked, mesmo serial) em PASS.

## Passo 6 - sonda depois da revogacao (lin-app01)

```bash
bash sonda-pki.sh --ca adcs --raiz raiz.pem --leaf leaf.pem --esperado revoked --exigir crl; echo rc=$?
```

## Rollback (DC01)

```powershell
powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v3.ps1 -CaSha256 <pin>
```

O rollback restaura so o que o v3.2 mudou com intencao registrada. Se qualquer valor
estiver fora disso (mudado por terceiro), ele RECUSA o plano inteiro e nada escreve.
Interrompido, o rerun termina o que falta, reinicia o CertSvc e republica a CRL antes
de marcar `desfeito_utc`. Nenhum arquivo e apagado. O leaf revogado fica no banco da
CA como trilha. `C:\ProgramData\atlas-m100-f9g\estado.json` fica.

## O que colar no card

As linhas `PASS`/`FAIL`/`NAO_MEDIDO`/`RECUSADO` e a linha `# fim`. O passo 1 ja sai
sanitizado. Nao cole o `estado.json` inteiro.

## NAO MEDIDO ate o console

- Todo o comportamento Windows: `certutil -setreg/-getcrl/-crl/-revoke`, `certreq
  -submit`, `appcmd list vdir`, ICertView, PowerShell 5.1, a ACL NTFS criada por
  `New-PastaProtegida` e lida por `Get-AclLocal`, e `HttpWebRequest` do .NET
  Framework. Inclui a serializacao JSON do 5.1: o script rele o estado e recusa
  antes de mutar se a lista nao voltar plana.
- Dono real do `estado.json` no DC01 (politica de dono padrao de Administradores):
  se nao for Administradores/SYSTEM, o Publicar para em `ESTADO-ACL` antes de
  mutar a CA (acima).
- Se o `certutil -crl` real segue reparse point: o script recusa antes de chamar,
  entao o caso nao e exercitado.
- Hardlink na pasta CertEnroll: nao e reparse point e nao e detectado.
- Se a CA do DC01 tem as entradas ldap com bit 1 (padrao de fabrica): se tiver, o
  Publicar recusa (acima).
- Se o ADCS codifica o espaco do nome da CA como `%20` no CDP/AIA. Se nao
  codificar, `LEAF-URLS` sai FAIL, visivel.
- `RSACng(2048)` efemero com `CertificateRequest` no .NET Framework do DC01.
- Porta 80 do DC01 vista do lin-app01: a sonda mede.
