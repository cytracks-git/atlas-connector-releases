# adcs-empresa-desfazer-v3.ps1 - Missao 100, F-9g (t_b1cfc2d9). Rollback do
# adcs-empresa-v3.ps1, SO do que ele mudou, lido do estado.json dele.
#
# Mesma trava do alvo (host, dominio, CA, sha256 -CaSha256, estado.json
# completo e com ACL so de Administradores/SYSTEM).
# Plano INTEIRO validado antes da primeira escrita. Por valor registrado
# (CRLPublicationURLs, CACertPublicationURLs, CRLDeltaPeriodUnits), com o
# original salvo como lista plana:
#   atual = original                             -> nada;
#   atual = gravado E situacao de escrita do v3  -> certutil -setreg CA\<nome>
#                                                   <original>, relido;
#   qualquer outro (mudou fora do v3, ou gravado sem intencao registrada)
#                                                -> RECUSADO, nada escrito.
# Journal: estado.desfazer.pendente=true e gravado ANTES da primeira
# restauracao e so volta a false depois de restart do CertSvc E certutil -crl
# confirmados (com os destinos relidos). Rodada interrompida em qualquer ponto:
# o rerun ve a pendencia e reinicia/republica, mesmo com os valores ja no
# original (parecer 16176 item 5, REPROVA 16178 item 4). Falha para tudo e nao
# marca desfeito.
# Arquivos .crl/.crt: o rollback minimo NAO apaga arquivo nenhum (parecer
# 16176 item 5, REPROVA 16178 item 5): nenhum caminho vindo do estado.json e
# usado para escrita. Os nomes sao os que a propria CA publica pela entrada
# local padrao; ficam e o rollback so os lista.
# NAO mexe em: AD, templates, Online Responder, chaves, cache/chain, IIS. O
# leaf de teste revogado fica no banco da CA (trilha de auditoria) e o
# estado.json fica, com desfazer.desfeito_utc.
#
# Uso, no DC01, PowerShell como administrador:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v3.ps1 -CaSha256 <pin da CA>
# rc: 0 tudo restaurado ou ja original; 1 algum FAIL; 2 uso ou RECUSADO.
param([string]$CaSha256 = "")

$script:CaShaDesfazer = $CaSha256
# Capturado ANTES do dot-source do v3: dentro dele $MyInvocation e o do v3.
$script:DesfazerCarregadoSo = ($MyInvocation.InvocationName -eq ".")
. (Join-Path $PSScriptRoot "adcs-empresa-v3.ps1") -Acao Estado -CaSha256 $CaSha256
$ErrorActionPreference = "Stop"

function Invoke-Desfazer([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $est = $f.Estado
  if ($null -eq $est) { throw (Get-Recusa "sem estado.json do v3: nada a desfazer, nada mexido") }
  $div = @(Test-EstadoCompleto $est)
  if ($div.Count -gt 0) {
    foreach ($x in $div) { Say ("RECUSADO   DESFAZER       " + $x) }
    throw (Get-Recusa "estado.json incompleto: $($div.Count) divergencia(s); NADA escrito")
  }
  $plano = @(Get-PlanoDesfazer $est $f.Ca)
  foreach ($p in $plano) { Say ("# plano " + $p.nome + ": " + $p.acao) }
  $ruins = @($plano | Where-Object { @("restaurar", "ja-original") -cnotcontains $_.acao })
  if ($ruins.Count -gt 0) {
    foreach ($p in $ruins) { Say ("RECUSADO   DESFAZ-" + $p.nome + " " + $p.acao + ": valor atual nao e o original nem o gravado pelo v3 com intencao registrada") }
    throw (Get-Recusa "plano com $($ruins.Count) valor(es) fora do v3; NADA escrito (conferir a mao)")
  }
  $restaurar = @($plano | Where-Object { $_.acao -ceq "restaurar" })
  if ($restaurar.Count -gt 0) {
    # Journal ANTES da primeira escrita: vai para o disco no Save-Estado da
    # situacao "restaurando", que precede cada -setreg.
    $j = $est.desfazer
    if ($null -eq $j) { $j = New-Object PSObject -Property @{ pendente = $true; iniciado_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); desfeito_utc = $null }; Set-Campo $est "desfazer" $j }
    else { $j.pendente = $true; $j.desfeito_utc = $null }
  }
  foreach ($p in $plano) {
    if ($p.acao -ceq "ja-original") { Write-Linha PASS "DESFAZ-$($p.nome)" "ja no valor original: nada escrito"; continue }
    $v = @($est.valores | Where-Object { "$($_.nome)" -ceq $p.nome })[0]
    $v.situacao = "restaurando"; Save-Estado $est
    $r = Set-ValorCa $p @($p.original)
    $lido = Get-ValorAtual (Get-CaInfo) $p.nome
    if ($r.Rc -ne 0 -or -not (Test-ListaIgual $lido @($p.original))) { Write-Linha FAIL "DESFAZ-$($p.nome)" ("certutil -setreg rc=$($r.Rc); relido difere do original: parado, desfazer pendente"); return }
    Write-Linha PASS "DESFAZ-$($p.nome)" ("original restaurado e relido: " + @($lido).Count + " item(ns)")
  }
  $pendente = $est.restartPendente -or ($null -ne $est.desfazer -and $est.desfazer.pendente)
  if ($pendente) {
    if (-not (Restart-Ca $est)) { return }
    if (-not (Publish-Crl $est $f.Ca)) { return }
    $est.restartPendente = $false
  } else { Write-Linha PASS "CERTSVC" "nada restaurado e nenhuma pendencia registrada: CertSvc NAO reiniciado" }
  foreach ($a in @($est.arquivos | Where-Object { $_ })) { Say ("# arquivo mantido (o rollback minimo nao apaga arquivo): " + $a.chave) }
  # Todos no original, CertSvc e CRL confirmados: nenhum valor e mais "nosso".
  # Se um terceiro regravar o valor do v3 depois disto, o plano o ve alheio.
  foreach ($v in @($est.valores)) { $v.situacao = "restaurado" }
  $agora = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  if ($null -eq $est.desfazer) { Set-Campo $est "desfazer" (New-Object PSObject -Property @{ pendente = $false; iniciado_utc = $agora; desfeito_utc = $agora }) }
  else { $est.desfazer.pendente = $false; if ([string]::IsNullOrEmpty("$($est.desfazer.desfeito_utc)")) { $est.desfazer.desfeito_utc = $agora } }
  Save-Estado $est
  Write-Linha PASS "DESFEITO" ("rollback concluido e registrado (desfeito_utc " + $est.desfazer.desfeito_utc + ")")
}

if ($script:DesfazerCarregadoSo) { return }

Say ("# adcs-empresa-desfazer-v3 host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say "uso: rode em PowerShell como administrador"; exit 2
}
if ((Get-Service -Name CertSvc -ErrorAction SilentlyContinue).Status -ne "Running") { Say "pre-condicao: CertSvc nao esta Running neste host"; exit 2 }
$recusado = $false
try { Invoke-Desfazer $script:CaShaDesfazer } catch {
  if ($_.Exception.Message -like "RECUSADO:*") { Say $_.Exception.Message; $recusado = $true }
  else { Write-Linha FAIL "EXCECAO" ($_.Exception.Message + " (linha " + $_.InvocationInfo.ScriptLineNumber + ")") }
}
Say ("# fim adcs-empresa-desfazer-v3 falhas=" + $script:Falhas + " recusado=" + $recusado)
if ($recusado) { exit 2 }
if ($script:Falhas -gt 0) { exit 1 }
exit 0
