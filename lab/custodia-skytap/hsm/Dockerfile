# HSM de LAB da custodia no Skytap (missao-100 F-8, card t_5a272f72).
# Desenho: docs/roadmap/CUSTODIA-SKYTAP-DESENHO-20261206.md (D-CSK-1).
#
# Dois alvos, como num cliente:
#   hsm     -> o "aparelho": SoftHSMv2 + `p11-kit server`, que exporta UM
#              token num socket UNIX. Leva opensc (`pkcs11-tool`) so para o
#              administrador do HSM e para a prova "por fora".
#   cliente -> o lado do Runner-HSM: so a biblioteca cliente
#              (`p11-kit-client.so`), como a lib PKCS#11 de um HSM de rede.
#              Sem SoftHSM, sem tokendir, sem ferramenta de chave.
#
# Pinos iguais aos de agent/hsm/lab/Dockerfile (SoftHSMv2 2.6.1-3, p11-kit
# 0.25.5-3, opensc 0.26.1-2), as versoes que a string `parity` MEASURED do
# perfil p11-kit do Runner-HSM 0.1.12 cita. Base pinada pelo digest do indice
# multi-arch (amd64 no Skytap, arm64 no ensaio do Mac).
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS base
# uid/gid fixos e nao-root. O socket e o tokendir sao dele, e o Runner-HSM
# roda com o mesmo uid para abrir o socket (p11-kit cria o socket 0600).
ARG HSM_UID=10001
ARG HSM_GID=10001
RUN groupadd -g "${HSM_GID}" hsm && useradd -u "${HSM_UID}" -g hsm -M -d /nonexistent -s /usr/sbin/nologin hsm

FROM base AS hsm
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      softhsm2=2.6.1-3 p11-kit=0.25.5-3 opensc=0.26.1-2 \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o hsm -g hsm -m 0700 /var/lib/softhsm/tokens /run/p11 \
 && usermod -aG softhsm hsm
# O pacote Debian deixa o conf e o tokendir sob root:softhsm 0640/0750; fora
# do grupo, C_Initialize falha com CKR_GENERAL_ERROR (medido no ensaio).
USER hsm
# `-f` primeiro plano; `-n` caminho do socket; a URI limita a exportacao ao
# token `atlas` (outro token do mesmo SoftHSM nao aparece para o cliente).
ENTRYPOINT ["p11-kit", "server", "-f", "--provider", "/usr/lib/softhsm/libsofthsm2.so", "-n", "/run/p11/p11.sock", "pkcs11:token=atlas"]

FROM base AS cliente
RUN apt-get update \
 && apt-get install -y --no-install-recommends p11-kit-modules=0.25.5-3 \
 && rm -rf /var/lib/apt/lists/* \
 && ln -s "$(ls -d /usr/lib/*-linux-gnu)/pkcs11/p11-kit-client.so" /usr/local/lib/p11-kit-client.so \
 && test -e /usr/local/lib/p11-kit-client.so
USER hsm
