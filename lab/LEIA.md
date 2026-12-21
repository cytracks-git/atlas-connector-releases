# Receitas de LAB da Missao 100 (Skytap)

Somente receitas de laboratorio descartavel, sem segredo. Origem: repositorio privado cytracks-atlas, rama exe/missao-100-f6-openbao-t_0fd344a7 (commit 530f0ad27) e exe/missao-100-f8-softhsm-t_5a272f72 (commit 2f0499239). Esta rama NAO e release: nao altera release.json nem a main.

Baixar numa VM (saida apenas): curl -fsSLO https://raw.githubusercontent.com/cytracks-git/atlas-connector-releases/lab/missao-100/lab/custodia-skytap/openbao/cofre.sh e conferir com SHA256SUMS.

F-9b (t_2237a278): `pki-adcs/` = ADCS do lab como CA de empresa. Origem: cytracks-atlas, rama exe/missao-100-f9b-adcs-t_2237a278 (commit a55301ddc); `sonda-pki.sh` e `sondar-adcs-v1.ps1` vem do F-9 (exe/missao-100-f9-cas-t_d24195d1, fb7e00ac7), sem mudanca. Roteiro: `pki-adcs/APLICAR-F9B.md`. No Windows: `Get-FileHash -Algorithm SHA256` e conferir aqui.
