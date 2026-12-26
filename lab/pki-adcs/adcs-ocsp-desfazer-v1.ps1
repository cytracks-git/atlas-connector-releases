# adcs-ocsp-desfazer-v1.ps1 - volta do adcs-ocsp-v1.ps1 (t_3ae6ab3c), na ordem do
# parecer CISO: AIA primeiro; folhas que ainda anunciam a URI; delegado revogado e
# chave dele apagada, com confirmacao do provedor; configuracao do responder;
# modelo; CRL. Plano inteiro validado antes da 1a escrita: valor mudado por terceiro
# recusa tudo. So destroi o que o diario vincula, relido antes de destruir. Folha viva
# que nao e a de teste PARA com o responder no ar: tratar com o H1 e rodar de novo.
# Preserva o Enroll do modelo, a funcao Online Responder e o v3.2. Interrompido,
# pode ser rodado de novo. Depois de desfeito, o estado fica e nada reaplica.
# Uso: .\adcs-ocsp-desfazer-v1.ps1 -CaSha256 <pin> -ManifestoSha256 <sha256> -JanelaConfirmada
# rc: 0 original relido; 1 parado; 2 recusado antes de escrever; 3 falta prova.
param([string]$CaSha256 = "", [string]$ManifestoSha256 = "", [switch]$JanelaConfirmada)
$ErrorActionPreference = "Stop"
$script:DesfazerSo = ($MyInvocation.InvocationName -eq ".")
. (Join-Path $PSScriptRoot "adcs-ocsp-v1.ps1") -Acao Estado -CaSha256 $CaSha256 -ManifestoSha256 $ManifestoSha256 -JanelaConfirmada:$JanelaConfirmada
function Get-PlanoOcsp($Est, $Ca, [byte[]]$CaDer) {
  $volta = @(); $div = @(Test-EstadoOcsp $Est)
  foreach ($v in @($Est.valores)) {
    $at = Get-Recurso $Ca $v.nome
    if (Test-ListaIgual $at @($v.original)) { continue }
    if ((Test-ListaIgual $at @($v.gravado)) -and @("intencao", "gravado", "restaurando") -ccontains "$($v.situacao)") { $volta += $v.nome } else { $div += "$($v.nome) mudado por terceiro" }
  }
  if ($volta -ccontains "ConfigOcsp") { $div += @(Test-ConfigVinculada $Est $Ca $CaDer) }
  New-Object PSObject -Property @{ Volta = $volta; Div = $div }
}
function Assert-ConfigVinculada($Est, $F) {
  $d = @(Test-ConfigVinculada $Est $F.Ca $F.CaDer); foreach ($x in $d) { Write-Linha FAIL "RESPONDER" "${x}: nada removido" }; $d.Count -eq 0
}
function Assert-ChaveNossa($Est) {
  # A chave e a do diario E o provedor a ve agora: sem isso, "ausente" depois nao provaria nada.
  $k = Get-ChaveLida $Est.ocsp.thumb
  if ($null -eq $k) { Write-Linha NAO_MEDIDO "CHAVE" "chave do delegado nao localizada: parado, configuracao do responder mantida"; return $false }
  Set-VinculoChave $Est $k
  $d = @(Test-ChaveVinculada $Est.ocsp $k); if ($d.Count -gt 0) { Write-Linha FAIL "CHAVE" "$($d[0]): nada apagado"; return $false }
  if ((Invoke-NaChave { Get-PresencaChave $Est.ocsp.chave }) -cne "presente") { Write-Linha NAO_MEDIDO "CHAVE" "chave do delegado nao confirmada no provedor: parado"; return $false }
  $true
}
function Remove-ChaveConferida($Est) {
  # Duas provas: exito explicito da exclusao, gravado no diario, e ausencia pelo identificador.
  $o = $Est.ocsp
  if ($o.excluida -ne $true) {
    if ((Invoke-NaChave { Remove-ChaveOcsp $o.chave }) -ne $true) { Write-Linha NAO_MEDIDO "CHAVE" "exclusao da chave sem confirmacao do provedor: parado"; return $false }
    $o.excluida = $true; Save-Fase $Est
  }
  $q = Invoke-NaChave { Get-PresencaChave $o.chave }
  if ($q -ceq "presente") { $o.excluida = $false; Save-Fase $Est; Write-Linha FAIL "CHAVE" "chave do delegado ainda presente no provedor"; return $false }
  if ($q -cne "ausente") { Write-Linha NAO_MEDIDO "CHAVE" "ausencia da chave no provedor nao confirmada: parado"; return $false }
  $o.apagada = $true; Save-Fase $Est; Write-Linha PASS "CHAVE" "exclusao confirmada pelo provedor e chave ausente pelo identificador"; $true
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
  # 2. Certificados vivos que dependem do responder. Delegado que nao e o do diario
  # nem ja existia no Publicar conta como alheio: nao se presume autoria.
  $nossos = @(); $alheios = @()
  foreach ($der in @(Get-CertsVivos $ca.Config)) {
    $x = New-X509 $der; $s = Format-Serial $x.SerialNumber; $sha = Get-Sha256Hex $der
    $delegado = @(Get-Ekus $x) -ccontains $script:OidEkuOcsp -and @($est.delegados) -cnotcontains $sha
    if ($sha -ceq "$($est.ocsp.sha256)") { $nossos += @{ Serial = $s; Motivo = 5 } }
    elseif ($sha -ceq "$($est.leaf.sha256)") { $nossos += @{ Serial = $s; Motivo = 1 } }
    elseif ($delegado -or @((Get-LeafUrls $der).Ocsp) -ccontains $script:OcspUri) { $alheios += $s }
  }
  if ($alheios.Count -gt 0) { Write-Linha FAIL "FOLHAS" "$($alheios.Count) certificado(s) vivo(s) dependem do responder, que segue no ar: $($alheios -join ' ')"; return }
  # 3. Chave do delegado (ocsp-nocheck: so revogar nao basta). Antes de revogar:
  # configuracao, certificado e chave ainda sao os do diario, senao nada mais muda.
  if ($p.Volta -ccontains "ConfigOcsp" -and -not (Assert-ConfigVinculada $est $f)) { return }
  $chave = $null -ne $est.ocsp -and $est.ocsp.apagada -ne $true
  if ($chave -and $est.ocsp.excluida -ne $true -and -not (Assert-ChaveNossa $est)) { return }
  foreach ($c in $nossos) { if (-not (Revoke-Serial $ca $c.Serial $c.Motivo)) { return } }
  if ($chave -and -not (Remove-ChaveConferida $est)) { return }
  if ($null -ne $est.ocsp) { Remove-CertServico $est.ocsp.thumb }
  if ($p.Volta -ccontains "ConfigOcsp") {
    if (-not (Set-Recurso $est "ConfigOcsp" "original" { if (Assert-ConfigVinculada $est $f) { Remove-ConfigOcsp $script:OcspId; 0 } else { 1 } })) { return }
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
