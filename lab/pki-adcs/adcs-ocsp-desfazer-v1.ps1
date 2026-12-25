# adcs-ocsp-desfazer-v1.ps1 - volta do adcs-ocsp-v1.ps1 (t_3ae6ab3c), na ordem do
# parecer CISO: AIA primeiro; folhas que ainda anunciam a URI; delegado revogado e
# chave dele apagada; configuracao do responder; modelo; CRL. Plano inteiro
# validado antes da 1a escrita: valor mudado por terceiro recusa tudo. Folha viva
# que nao e a de teste PARA com o responder no ar: tratar com o H1 e rodar de novo.
# Preserva o Enroll do modelo, a funcao Online Responder e o v3.2. Interrompido,
# pode ser rodado de novo. Depois de desfeito, o estado fica e nada reaplica.
# Uso: .\adcs-ocsp-desfazer-v1.ps1 -CaSha256 <pin> -ManifestoSha256 <sha256> -JanelaConfirmada
# rc: 0 original relido; 1 parado; 2 recusado antes de escrever; 3 falta prova.
param([string]$CaSha256 = "", [string]$ManifestoSha256 = "", [switch]$JanelaConfirmada)
$ErrorActionPreference = "Stop"
$script:DesfazerSo = ($MyInvocation.InvocationName -eq ".")
. (Join-Path $PSScriptRoot "adcs-ocsp-v1.ps1") -Acao Estado -CaSha256 $CaSha256 -ManifestoSha256 $ManifestoSha256 -JanelaConfirmada:$JanelaConfirmada
function Get-CertsVivos([string]$Config) {
  # Banco da CA (ICertView): DER de todo certificado emitido, nao revogado e nao
  # vencido (1 dia de folga: o fuso do banco nao foi medido).
  $v = New-Object -ComObject CertificateAuthority.View; $v.OpenConnection($Config); $v.SetResultColumnCount(1)
  $v.SetResultColumn($v.GetColumnIndex(0, "RawCertificate"))
  $v.SetRestriction($v.GetColumnIndex(0, "Request.Disposition"), 1, 0, $script:DispEmitido)   # CVR_SEEK_EQ
  $v.SetRestriction($v.GetColumnIndex(0, "NotAfter"), 8, 0, (Get-Date).AddDays(-1))           # CVR_SEEK_GE
  $linhas = $v.OpenView()
  while ($linhas.Next() -ne -1) {
    $c = $linhas.EnumCertViewColumn()
    while ($c.Next() -ne -1) { , [Convert]::FromBase64String(("" + $c.GetValue(1)) -replace "\s", "") }   # CV_OUT_BASE64
  }
}
function Get-PlanoOcsp($Est, $Ca, [byte[]]$CaDer) {
  $volta = @(); $div = @(Test-EstadoOcsp $Est)
  foreach ($v in @($Est.valores)) {
    $at = Get-Recurso $Ca $v.nome
    if (Test-ListaIgual $at @($v.original)) { continue }
    if ((Test-ListaIgual $at @($v.gravado)) -and @("intencao", "gravado", "restaurando") -ccontains "$($v.situacao)") { $volta += $v.nome } else { $div += "$($v.nome) mudado por terceiro" }
  }
  if ($volta -ccontains "ConfigOcsp") { $div += @(Test-ConfigNossa $Ca $CaDer) }
  New-Object PSObject -Property @{ Volta = $volta; Div = $div }
}
function Invoke-OcspDesfazer {
  if (-not (Assert-Janela)) { return }
  $f = Assert-AlvoDoLab $script:OcspPin; $est = $f.Estado; $ca = $f.Ca
  if (@("", "desfeito") -ccontains "$($est.fase)") { throw (Get-Recusa "fase '$($est.fase)': nada a desfazer") }
  $p = Get-PlanoOcsp $est $ca $f.CaDer
  Assert-SemDivergencia @(Test-RegrasAcl (Get-AclLocal $PSScriptRoot) "pasta de trabalho"; Test-DestinosAgora; $p.Div)
  Save-Fase $est "desfazendo"
  # 1. AIA. Reinicia sempre que o AIA foi tocado: a rodada anterior pode ter caido antes.
  if ($p.Volta -ccontains "CACertPublicationURLs" -and -not (Set-Recurso $est "CACertPublicationURLs" "original" { param($v) (Set-ValorCa $v @($v.original)).Rc })) { return }
  if ("$(@($est.valores)[2].situacao)" -cne "original" -and -not ((Assert-DestinosAgora "CERTSVC" "reiniciar o CertSvc") -and (Restart-Ca $est))) { return }
  # 2. Certificados vivos que dependem do responder.
  $cfg = @(Get-ConfigsOcsp | Where-Object { $_.Id -ceq $script:OcspId })[0]
  if ($null -eq $est.ocsp -and $cfg.Cert) { $x = New-X509 $cfg.Cert; $est.ocsp = New-Object PSObject -Property @{ serial = (Format-Serial $x.SerialNumber); thumb = $x.Thumbprint; apagada = $false }; Save-Fase $est }
  $nossos = @(); $alheios = @()
  foreach ($der in @(Get-CertsVivos $ca.Config)) {
    $x = New-X509 $der; $s = Format-Serial $x.SerialNumber
    $delegado = @(Get-Ekus $x) -ccontains $script:OidEkuOcsp -and $x.NotBefore.ToUniversalTime() -ge ([DateTimeOffset]$est.criado_utc).UtcDateTime
    if ($x.Thumbprint -eq "$($est.ocsp.thumb)") { $nossos += @{ Serial = $s; Motivo = 5 } }
    elseif ((Get-Sha256Hex $der) -eq "$($est.leaf.sha256)") { $nossos += @{ Serial = $s; Motivo = 1 } }
    elseif ($delegado -or @((Get-LeafUrls $der).Ocsp) -ccontains $script:OcspUri) { $alheios += $s }
  }
  if ($alheios.Count -gt 0) { Write-Linha FAIL "FOLHAS" "$($alheios.Count) certificado(s) vivo(s) dependem do responder, que segue no ar: $($alheios -join ' ')"; return }
  # 3. Chave do delegado (ocsp-nocheck: so revogar nao basta). Sem acha-la, nada mais muda.
  $chave = $null -ne $est.ocsp -and -not $est.ocsp.apagada
  if ($chave -and $null -eq (Invoke-ChaveOcsp $est.ocsp.thumb)) { Write-Linha NAO_MEDIDO "CHAVE" "chave do delegado nao localizada: parado, configuracao do responder mantida"; return }
  foreach ($c in $nossos) { if (-not (Revoke-Serial $ca $c.Serial $c.Motivo)) { return } }
  if ($chave) {
    Invoke-ChaveOcsp $est.ocsp.thumb $true
    if ($null -ne (Invoke-ChaveOcsp $est.ocsp.thumb)) { Write-Linha FAIL "CHAVE" "chave do delegado ainda presente"; return }
    $est.ocsp.apagada = $true; Save-Fase $est; Write-Linha PASS "CHAVE" "chave do delegado apagada"
  }
  if ($p.Volta -ccontains "ConfigOcsp") {
    if (-not (Set-Recurso $est "ConfigOcsp" "original" { Remove-ConfigOcsp $script:OcspId; 0 })) { return }
    Restart-OcspSvc
  }
  # 4. Modelo; 5. CRL funcional com os nossos revogados; 6. tudo relido.
  if ($p.Volta -ccontains "CATemplates" -and -not (Set-Recurso $est "CATemplates" "original" { (Invoke-Nativo "certutil" @("-SetCATemplates", "-$($script:OcspModelo)")).Rc })) { return }
  if (-not (Publish-CrlConferida $est $ca $f.CaDer @($nossos | ForEach-Object { $_.Serial }))) { return }
  $agora = Get-CaInfo
  foreach ($v in @($est.valores)) { if (-not (Test-ListaIgual (Get-Recurso $agora $v.nome) @($v.original))) { Write-Linha FAIL "RELIDO" "$($v.nome) difere do original: nao desfeito" } }
  if ($script:Falhas -gt 0) { return }
  Save-Fase $est "desfeito"; Write-Linha PASS "DESFEITO" "AIA, responder e modelo no original; CRL base servida"
}
if ($script:DesfazerSo) { return }
Assert-Host
exit (Invoke-Principal "adcs-ocsp-desfazer-v1" { Invoke-OcspDesfazer })
