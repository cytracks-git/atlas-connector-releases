# APLICAR-OCSP - OCSP no ADCS do lab (t_3ae6ab3c)

Implementa as condicoes 1 a 5 do `PARECER-CISO-OCSP.md` (cytracks-atlas, PR 2689).
**Nao rodar antes da revisao independente e do parecer CISO do SHA exato.** So no
DC01 do lab. Exige o ciclo F-9g (v3.2) aplicado e com a folha dele revogada.

## O operador garante (o script so cobra a confirmacao)

- `-CaSha256`: sha256 DER da raiz lido na **WIN-APP02**, nunca no DC01 nem por HTTP.
- `-ManifestoSha256`: sha256 do `lab/SHA256SUMS` do SHA aprovado, vindo do parecer.
- `-JanelaConfirmada`: ninguem mais emite durante a janela, e a CRL base atende os
  clientes sem delta e sem LDAP. O script nao mede isso.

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

Na lin-app01, com a folha **revogada do F-9g** (rc esperado 0):

```bash
bash sonda-ocsp-direta.sh --raiz raiz.pem --leaf leaf-f9g.pem --pin <pin> --esperado revoked
```

Copie a linha `PROVA`, sem a palavra `PROVA`. Vale 1 hora. Ela e transportada pelo
operador, nao assinada: prova o que a sonda leu, nao quem a rodou.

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
rode `.\adcs-ocsp-desfazer-v1.ps1 @p`. Ele volta o AIA primeiro. Se sair `FAIL
FOLHAS`, ha certificado vivo que depende do responder (inclusive delegado renovado
sozinho): o responder fica no ar; trate com o H1 e rode de novo. Se sair
`NAO_MEDIDO CHAVE` (rc 3), a chave do delegado nao foi achada: a volta para ali, sem
revogar o delegado nem remover configuracao ou modelo. Trate com o H1; rodar de novo
repete a parada ate a chave ser achada. Queda logo depois de apagar a chave tambem
para ali: o script nao presume a destruicao. O Enroll do modelo
nao e tocado. O desfazer do F-9g so roda depois deste. No card, cole so as linhas
`PASS`/`FAIL`/`NAO_MEDIDO`/`RECUSADO` e `# fim`.

## NAO MEDIDO ate o console

Tudo que depende do Windows: PowerShell 5.1, `certutil -SetCATemplates` (grava o
modelo no objeto da CA no AD), COM `CertAdm.OCSPAdmin`, repositorio e chave CNG do
servico OCSPSvc, ACL do modelo no AD, ICertView. Chave do delegado nao localizada
sai `NAO_MEDIDO CHAVE` (rc 3) e bloqueia nos dois scripts. Prova offline: `testar-ocsp-v1.sh`.
