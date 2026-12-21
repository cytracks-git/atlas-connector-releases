# adcs-empresa-desfazer-v3.ps1 - Missao 100, F-9g (t_b1cfc2d9). Rollback do
# adcs-empresa-v3.ps1, SO do que ele mudou, lido do estado.json dele.
#
# Mesma trava do alvo (host, dominio, CA, sha256 -CaSha256, estado.json).
# Por valor registrado (CRLPublicationURLs, CACertPublicationURLs,
# CRLDeltaPeriodUnits), com o original salvo como lista plana:
#   atual = gravado pelo v3 -> certutil -setreg CA\<nome> <original>, relido;
#   atual = original        -> nada;
#   outro                   -> mudou fora do v3: preservado, FAIL.
# CertSvc reiniciado e certutil -crl SO se algum valor foi restaurado.
# Arquivos .crl/.crt: apaga SO o que o v3 criou (criado=true) e que ainda tem
# o sha256 que ele gravou; arquivo preexistente ou alterado fica.
# NAO mexe em: AD, templates, Online Responder, chaves, cache/chain, IIS. O
# leaf de teste revogado fica no banco da CA (trilha de auditoria) e o
# estado.json fica, com desfeito_utc.
#
# Uso, no DC01, PowerShell como administrador:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v3.ps1 -CaSha256 <sha256 da CA>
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
  $plano = @(Get-PlanoDesfazer $est $f.Ca)
  foreach ($p in $plano) { Say ("# plano " + $p.nome + ": " + $p.acao) }
  $restaurou = $false
  foreach ($p in $plano) {
    switch ($p.acao) {
      "ja-original" { Write-Linha PASS "DESFAZ-$($p.nome)" "ja no valor original: nada escrito" }
      "restaurar" {
        $r = Set-ValorCa $p @($p.original)
        $lido = Get-ValorAtual (Get-CaInfo) $p.nome
        if ($r.Rc -eq 0 -and (Test-ListaIgual $lido @($p.original))) {
          $restaurou = $true
          Write-Linha PASS "DESFAZ-$($p.nome)" ("original restaurado e relido: " + (@($lido) -join " | "))
        } else { Write-Linha FAIL "DESFAZ-$($p.nome)" ("certutil -setreg rc=$($r.Rc); relido: " + (@($lido) -join " | ")) }
      }
      default { Write-Linha FAIL "DESFAZ-$($p.nome)" "$($p.acao): valor atual nao e o original nem o gravado pelo v3; preservado" }
    }
  }
  if ($restaurou -or $est.restartPendente) {
    $est.restartPendente = $true; Save-Estado $est
    if (Restart-Ca $est) { $est.restartPendente = $false; Save-Estado $est; Publish-Crl $est $f.Ca }
  } else { Write-Linha PASS "CERTSVC" "nada restaurado: CertSvc NAO reiniciado" }
  foreach ($a in @($est.arquivos | Where-Object { $_ })) {
    $atual = Get-ShaArquivo "$($a.caminho)"
    $acao = Get-AcaoDesfazerArquivo $atual $a
    switch ($acao) {
      "apagar" {
        Remove-Item -Force -LiteralPath "$($a.caminho)"
        Write-Linha PASS "DESFAZ-ARQ-$($a.chave)" "$($a.caminho) criado pelo v3 e intacto: apagado"
      }
      "mudou-mantido" { Write-Linha FAIL "DESFAZ-ARQ-$($a.chave)" "$($a.caminho) mudou depois do v3 (sha256 $atual): preservado" }
      default { Write-Linha PASS "DESFAZ-ARQ-$($a.chave)" "$($a.caminho): $acao" }
    }
  }
  Set-Campo $est "desfeito_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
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
