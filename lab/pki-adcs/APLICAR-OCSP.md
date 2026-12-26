# APLICAR-OCSP - OCSP no ADCS do lab (t_3ae6ab3c)

Implementa as condicoes 1 a 5 do `PARECER-CISO-OCSP.md` (cytracks-atlas, PR 2689).
**Nao rodar antes da revisao independente e do parecer CISO do SHA exato.** So no
DC01 do lab. Exige o ciclo F-9g (v3.2) aplicado e com a folha dele revogada.

## O operador garante (o script so cobra a confirmacao)

- `-CaSha256`: sha256 DER da raiz lido na **WIN-APP02**, nunca no DC01 nem por HTTP.
- `-ManifestoSha256`: sha256 do `lab/SHA256SUMS` do SHA aprovado, vindo do parecer.
- `-JanelaConfirmada`: ninguem mais emite durante a janela, e a CRL base atende os
  clientes sem delta e sem LDAP. O script nao mede isso.
- `--ip` da sonda: IPv4 interno do DC01 lido **no console do DC01**, nunca pelo DNS.
  A sonda compara o DNS com ele. Nao escreva o endereco no repositorio publico.
- Relogios da lin-app01 e do DC01 sincronizados: a prova nao tem folga de relogio.

## Passo 0 - DC01

Crie `C:\m100\ocsp` como no passo 0 do `APLICAR-F9G.md` (dono e acesso so de
Administradores e SYSTEM, sem heranca). Copie do SHA aprovado: `SHA256SUMS`,
`adcs-empresa-v3.ps1`, `adcs-ocsp-v1.ps1`, `adcs-ocsp-desfazer-v1.ps1`,
`sonda-ocsp-direta.sh` e `sonda-pki.sh`. Confira **a mao** com `Get-FileHash`: a
checagem interna repete o manifesto a cada passo, mas um script trocado mentiria.

O Online Responder precisa estar com o app `/ocsp` criado. Se sair `Online
Responder sem servico ou app /ocsp`, pare: instalar e decisao do H1.

## Passos

```powershell
Set-ExecutionPolicy -Scope Process Bypass
$p = @{ CaSha256 = "<pin>"; ManifestoSha256 = "<sha256>"; JanelaConfirmada = $true }
.\adcs-ocsp-v1.ps1 -Acao Estado @p       # so le; qualquer "informativo" inesperado: pare
.\adcs-ocsp-v1.ps1 -Acao Publicar @p     # rc esperado 0
.\adcs-ocsp-v1.ps1 -Acao Configurar @p   # rc esperado 0
```

`Configurar` grava no diario o certificado delegado e o identificador da chave dele no
provedor. Os passos seguintes releem configuracao, certificado e custodia da chave, e
recusam se algo mudou. So passa chave nao exportavel, do provedor de software do
Windows, com DACL so de SYSTEM, Administradores e OCSPSvc, e legivel pelo OCSPSvc.

Na lin-app01, com a folha **revogada do F-9g** (rc esperado 0):

```bash
bash sonda-ocsp-direta.sh --ip <ip-do-dc01> --raiz raiz.pem --leaf leaf-f9g.pem --pin <pin> --esperado revoked
```

Se o nome nao resolver so para `--ip`, a sonda sai em rc 1 sem abrir conexao. Copie a
linha `PROVA`, sem a palavra `PROVA`. Vale 1 hora e nunca alem do `next`: o passo `Aia`
confere na entrada e de novo antes de gravar. Ela e transportada pelo operador, nao
assinada: prova o que a sonda leu, nao quem a rodou.

```powershell
.\adcs-ocsp-v1.ps1 -Acao Aia -ProvaLinApp01 "ocsp1;serial=..." @p   # rc esperado 0
.\adcs-ocsp-v1.ps1 -Acao EmitirTeste @p                             # rc esperado 0; salve o PEM
```

Na lin-app01: `bash sonda-pki.sh --ca adcs --raiz raiz.pem --leaf leaf.pem --esperado good --exigir crl,ocsp`.
So entao `-Acao Revogar` (rc esperado 0). Espere o responder reler a CRL (1 min) e
repita com `--esperado revoked`. rc 0 e prova completa; rc 3 com `rc_exigir=0` e
prova parcial (CDP LDAP nao lido). Controle negativo: `--esperado good` depois da
revogacao da rc 1 com `motivo=STATUS`.

## Falha e volta

rc 1 ou 3 no meio de um passo: **nao repita**, o script recusa. Suspenda emissoes e
rode `.\adcs-ocsp-desfazer-v1.ps1 @p`. Ele volta o AIA primeiro e so destroi o que o
diario vincula. O Enroll do modelo nao e tocado. O desfazer do F-9g so roda depois
deste. Onde ele para:

- `RECUSADO` com `certificado do responder nao e o vinculado no diario` (rc 2): o
  delegado foi trocado, renovado sozinho, ou `Configurar` caiu antes de vincula-lo.
  Nada foi escrito, **nem o AIA voltou**. O script nao presume autoria: trate com o H1.
- `FAIL FOLHAS` (rc 1): ha certificado vivo que depende do responder, ou delegado que
  nao e o do diario. O responder fica no ar; trate com o H1 e rode de novo.
- `FAIL RESPONDER` ou `FAIL CHAVE ... difere` (rc 1): configuracao, certificado ou
  chave mudou durante a volta. Configuracao do responder e modelo ficam.
- `NAO_MEDIDO CHAVE` (rc 3): chave nao localizada, copias do delegado que divergem em
  identidade ou custodia (linha `# chave: N copias ... divergem`), exclusao sem confirmacao
  do provedor, ou ausencia nao confirmada pelo identificador. Configuracao do responder e
  modelo ficam. Trate com o H1; rodar de novo retoma do que o diario confirmou. Queda
  entre apagar a chave e gravar o diario tambem para aqui: o script nao presume a
  destruicao.

No card, cole so as linhas `PASS`/`FAIL`/`NAO_MEDIDO`/`RECUSADO` e `# fim`. Evidencia de
campo e `estado.json` ficam fora do repositorio publico.

## NAO MEDIDO ate o console

Tudo que depende do Windows: PowerShell 5.1, `certutil -SetCATemplates` (grava o
modelo no objeto da CA no AD), COM `CertAdm.OCSPAdmin`, repositorio e chave CNG do
servico OCSPSvc (DACL, `ServiceSidType`, exclusao, pasta de chaves do provedor), ACL do
modelo no AD, ICertView. Leitura que falhar bloqueia; nao vira ausencia. O acesso do
servico a chave e conferido pela DACL e pelo SID do servico, nao por uma assinatura de
teste: quem prova a assinatura e a sonda. Prova offline: `testar-ocsp-v1.sh`.
