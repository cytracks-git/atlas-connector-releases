# OpenBao da custodia no Skytap (missao-100 F-6). Sem `-dev`.
ui            = false
disable_mlock = true

# Arquivo no volume nomeado `<projeto>-openbao-dados`: restart e recriacao do
# conteiner preservam KV, PKI, politicas e tokens. O preco e o unseal a cada
# boot (`cofre.sh unseal`), a mesma cerimonia de um cofre de cliente.
storage "file" {
  path = "/openbao/file"
}

# TLS com certificado da CA do lab. `api_addr` vem de BAO_API_ADDR (compose).
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/openbao/tls/bao.crt"
  tls_key_file  = "/openbao/tls/bao.key"
}

# Audit device declarativo: o OpenBao 2.6 recusa `bao audit enable` pela API
# (medido no ensaio: "cannot enable audit device via API; use declarative,
# config-based audit device management instead"). Ligado desde o primeiro
# boot, antes de qualquer wrap (desenho §4 item 4). Volume nomeado auditoria.
audit "file" "file" {
  description = "custodia: trilha de auditoria em arquivo"
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
