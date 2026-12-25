# Receitas de LAB da Missao 100 (Skytap)

Somente receitas de laboratorio descartavel, sem segredo. Origem: repositorio privado cytracks-atlas, rama exe/missao-100-f6-openbao-t_0fd344a7 (commit 530f0ad27) e exe/missao-100-f8-softhsm-t_5a272f72 (commit 2f0499239). Esta rama NAO e release: nao altera release.json nem a main.

Baixar numa VM (saida apenas): curl -fsSLO https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/lab/missao-100/lab/custodia-skytap/openbao/cofre.sh e conferir com SHA256SUMS. Os caminhos do manifesto partem da raiz do repositorio: `sha256sum -c lab/SHA256SUMS`.

OCSP (t_3ae6ab3c): `pki-adcs/adcs-ocsp-v1.ps1`, `adcs-ocsp-desfazer-v1.ps1` e `sonda-ocsp-direta.sh` aplicam e desfazem o OCSP no ADCS do lab, pelas condicoes 1 a 5 do parecer CISO (cytracks-atlas PR 2689), por cima do F-9g v3.2. Roteiro: `pki-adcs/APLICAR-OCSP.md`. Prova offline: `pki-adcs/testar-ocsp-v1.sh`. NAO rodar no DC01 antes da revisao independente e do parecer CISO do SHA exato.

F-9g (t_b1cfc2d9): `pki-adcs/` = ADCS do lab em escopo minimo (v3.1, rodada 2): CDP/AIA por HTTP e CRL delta desligada; sem AD, template, OCSP, `-DeleteKey` ou filtro do IIS; recusa se a CA tiver destino de escrita (bit 1/64) fora de CertEnroll, o que inclui o ldap de fabrica. Origem: cytracks-atlas, rama exe/missao-100-f9g-adcs-t_b1cfc2d9 (commit 9fcf37191). A rodada 1 (v3, commit 64f064a43) levou REPROVA do revisor e NO-GO do CISO (F-9i) e foi substituida aqui. Os scripts v2 (F-9d) levaram NO-GO do CISO (F-9e) e sairam daqui. `sonda-pki.sh` e `sondar-adcs-v1.ps1` vem do F-9, sem mudanca. Roteiro: `pki-adcs/APLICAR-F9G.md`. NAO rodar antes da revisao independente e do re-gate CISO. No Windows: `Get-FileHash -Algorithm SHA256` e conferir aqui.
