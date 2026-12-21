# Cofre da custodia no Skytap: OpenBao + Runner-Vault 0.3.1

Missao 100, F-6 (card t_0fd344a7). Desenho: `docs/roadmap/CUSTODIA-SKYTAP-DESENHO-20261206.md`.
Host do cofre: `lin-svr01.delinea.lab` (decisao H1, 20/12). Alvo com Runner: `lin-app01`.

| Arquivo               | Papel                                                                                                                                                 |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `compose.yaml`        | OpenBao 2.6.2 sem `-dev`, storage `file` no volume nomeado `<projeto>-openbao-dados`, audit no volume `<projeto>-openbao-auditoria`, TLS da CA do lab |
| `bao.hcl`             | listener TLS, storage, audit device declarativo                                                                                                       |
| `compose.runner.yaml` | Runner-Vault servido, distroless nonroot, na rede do cofre                                                                                            |
| `cofre.sh`            | subir, init, unseal, configurar, revogar-root, binario, runner, destruir                                                                              |
| `prova.sh`            | prova viva: `antes`, `selado`, `depois`                                                                                                               |
| `ensaio-local.sh`     | ensaio descartavel no Docker do Mac, de ponta a ponta                                                                                                 |

## Regras

- Nenhum segredo no repositorio, em argv, em env de `docker` ou em evidencia. Token e unseal key entram pelo stdin.
- `CUSTODIA_SEGREDOS` fica fora do clone, 0700. Guarda `init.json` (0600), `tokens/*.token` (0600, dono = uid do Runner), `runner-vault.json` e `runner-estado/`.
- NUNCA `docker volume prune` nem `docker compose down -v`. O volume nomeado e o cofre. Para desfazer o LAB: `cofre.sh destruir --sim-apagar-o-cofre`, que apaga so por nome.
- O tenant e o UUID do LABBR. O tenant raiz nunca entra aqui. `cofre.sh configurar` recusa valor que nao seja UUID.

## Variaveis

```sh
export CUSTODIA_PROJETO=custodia
export CUSTODIA_FQDN=lin-svr01.delinea.lab
export CUSTODIA_TENANT=bd0c218b-3e96-413e-bae1-88e4013e0d6c   # LABBR
export CUSTODIA_SEGREDOS=/srv/custodia/segredos               # fora do clone, 0700
export CUSTODIA_TLS=/srv/custodia/tls                         # bao.crt, bao.key, ca.crt da CA do lab
export CYTRACKS_PLATFORM_URL=<URL servida da plataforma>
export RUNNER_VAULT_BIN=<caminho do binario servido>          # conferido por `cofre.sh binario`
```

`bao.crt` precisa do SAN `DNS:lin-svr01.delinea.lab`, emitido pela CA do lab.
No host: `bao.key` com dono uid 100 (openbao na imagem, medido no ensaio) e modo 0600.
No lin-svr01 isso e NAO MEDIDO: o ensaio no Mac usa 0644 por causa do bind do Docker Desktop.

## Cerimonia

1. `cofre.sh subir`. Saida esperada: `initialized=False sealed=True version=2.6.2`.
2. `cofre.sh init`. Grava `init.json` 0600 em `CUSTODIA_SEGREDOS` e nao imprime nada secreto.
3. Unseal. A chave entra pelo stdin, nunca por argumento:
   `python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["unseal_keys_b64"][0])' "$CUSTODIA_SEGREDOS/init.json" | cofre.sh unseal`.
   Saida esperada: `sealed=False`.
4. `cofre.sh configurar`. Cria KV v2 com `cas_required`, PKI `byov-lab` com allowlist `delinea.lab`,
   as politicas E5/E7 no prefixo do tenant, a politica `atlas-hsm-pin` e 5 tokens orfaos 0600.
   Os tokens sao orfaos porque a revogacao do root revoga todos os filhos.
   `tokens/hsm-pin.token` e do PIN do SoftHSM (`../hsm/hsm.sh pin-cofre` e `pin-runner`):
   cria e le so em `kv/data/atlas-hsm/<tenant>/`, le a metadata desse prefixo, sem list,
   sem update, sem delete. `atlas-gravacao` e `atlas-leitura` nao cobrem esse prefixo
   (403 medido no lin-svr01 em 21/12; card t_c906620d).
   O cofre criado antes desta politica nao a tem, e o root ja foi revogado: no LAB, `cofre.sh
destruir --sim-apagar-o-cofre` e refazer do passo 1; em cliente, `bao operator generate-root` (NAO ensaiado).
5. `cofre.sh revogar-root`. Revoga o root token e o apaga do `init.json`.
6. O H1 tira a unseal key da VM e do chat. Depois disso, cada boot do cofre exige o passo 3.
7. `cofre.sh binario "$RUNNER_VAULT_BIN" public/agent/vault/release.json linux_amd64`, depois `cofre.sh runner`.

Os tokens expiram no TTL padrao do OpenBao (768 h, medido no ensaio como `ttl restante` em `prova.sh`).
Antes disso, o operador emite tokens novos com um root gerado por `bao operator generate-root`.
Esse procedimento de renovacao NAO foi ensaiado.

## Host Rocky 9 (lin-svr01)

- firewalld ligado: abrir so `8200/tcp`, de preferencia restrito a origem `lin-app01`.
- SELinux Enforcing: os binds usam `:z`. Efeito no lin-svr01 NAO MEDIDO ate o card F-6b.
- DNS 10.0.0.1, sem `/etc/hosts`. A CA do lab entra nos trust anchors dos clientes.

## Prova

No host do cofre, depois da cerimonia:

```sh
prova.sh antes           # escreve e le com as credenciais do Runner e do PIN do HSM + negativos
docker compose -f compose.yaml restart openbao
prova.sh selado          # selado recusa leitura com token valido (503)
<unseal pelo stdin>
prova.sh depois          # o que `antes` gravou sobreviveu
```

De outra VM: lin-app01 nao tem Docker (medicao de 20/12), entao a prova a partir dele fica no card F-6b.
No proprio lin-svr01, contra a porta publicada: `PROVA_REDE=host prova.sh antes`.
Ensaio completo no Mac: `bash labs/custodia-skytap/openbao/ensaio-local.sh`.
O ensaio NAO prova DNS do Skytap, firewall, CA do lab nem enrolamento do Runner na plataforma.
