# adcs-empresa-desfazer-v1.ps1 - Missao 100, F-9b (t_2237a278). ROLLBACK.
#
# Desfaz o que adcs-empresa-v1.ps1 mudou na CA do LAB, lendo o mesmo
# C:\ProgramData\atlas-m100-f9b\estado.json. So desfaz o que o estado registra
# como feito por este script; o que ja existia antes fica como estava.
#
#   1) revoga os leafs de teste ainda nao revogados (motivo 5,
#      cessationOfOperation): nao ha como "desemitir"; a revogacao e o
#      caminho de volta de um certificado emitido;
#   2) restaura CRLPublicationURLs e CACertPublicationURLs originais
#      (certutil -setreg), reinicia CertSvc e publica a CRL;
#   3) apaga a configuracao de revogacao do Online Responder e, se este script
#      configurou a funcao, Uninstall-AdcsOnlineResponder;
#   4) apaga do LocalMachine\My os certificados de assinatura OCSP que o
#      responder pediu depois do backup;
#   5) tira da CA os templates que este script publicou e a ACE do computador
#      no template OCSPResponseSigning (so se nao havia outra ACE dele);
#   6) IIS: tira o diretorio virtual CertEnroll e o allowDoubleEscaping, se
#      criados aqui; apaga o .crt da CA e a pasta m100-f9b, se criados aqui;
#   7) renomeia estado.json para estado-desfeito-<utc>.json (auditoria).
#
# Fallback total do registro da CA: reg import do backup-ca-config.reg que o
# Publicar gravou (ver APLICAR-F9B.md, secao Rollback).
#
# Uso, no DC01, PowerShell como administrador do dominio:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v1.ps1
# rc: 0 = tudo desfeito; 1 = algum passo falhou (o estado.json fica, para
# rodar de novo); 2 = uso/pre-condicao.
param([switch]$ManterLeafs)

$ErrorActionPreference = "Stop"
$script:Falhas = 0
$Pasta = Join-Path $env:ProgramData "atlas-m100-f9b"
$ArqEstado = Join-Path $Pasta "estado.json"
$CertEnroll = Join-Path $env:SystemRoot "System32\CertSrv\CertEnroll"
$AppCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"

function Say([string]$Texto) { [Console]::Out.WriteLine($Texto) }
function Write-Linha([string]$Estado, [string]$Item, [string]$Detalhe) {
  Say ("{0,-10} {1,-14} {2}" -f $Estado, $Item, $Detalhe)
  if ($Estado -eq "FAIL") { $script:Falhas++ }
}
function Invoke-Nativo([string]$Exe, [string[]]$Argumentos) {
  $ErrorActionPreference = "Continue"
  $out = & $Exe @Argumentos 2>&1 | ForEach-Object { "$_" }
  New-Object PSObject -Property @{ Rc = $LASTEXITCODE; Saida = @($out) }
}
function Join-ParaCertutil([string[]]$Entradas) {
  foreach ($e in $Entradas) {
    if ($e.Contains('\n') -or $e.Contains('"')) { throw "entrada nao representavel no certutil -setreg: '$e'" }
  }
  [string]::Join('\n', $Entradas)
}

Say ("# adcs-empresa-desfazer-v1 host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say "uso: rode em PowerShell como administrador"; exit 2
}
if (-not (Test-Path $ArqEstado)) { Say "nada a desfazer: $ArqEstado ausente (o adcs-empresa-v1 nunca mudou esta CA)"; exit 0 }
$est = Get-Content -Raw $ArqEstado | ConvertFrom-Json
$base = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
$ativa = (Get-ItemProperty -Path $base -Name Active).Active
$chave = Join-Path $base $ativa
$p = Get-ItemProperty -Path $chave
$config = $p.CAServerName + "\" + $p.CommonName
if ($config -ne $est.ca) { Say "pre-condicao: estado.json e da CA '$($est.ca)', a CA ativa e '$config'"; exit 2 }

try {
  # 1) leafs de teste
  if (-not $ManterLeafs) {
    foreach ($l in @($est.leafs)) {
      if ($null -eq $l -or $l.revogado_utc) { continue }
      $r = Invoke-Nativo "certutil" @("-config", $config, "-revoke", $l.serial, "5")
      if ($r.Rc -eq 0) { Write-Linha PASS "LEAF" "$($l.cn) serial $($l.serial) revogado (motivo 5)" }
      else { Write-Linha FAIL "LEAF" "$($l.cn) serial $($l.serial): certutil -revoke rc=$($r.Rc)" }
    }
  }

  # 2) registro da CA
  foreach ($nome in @("CRLPublicationURLs", "CACertPublicationURLs")) {
    $orig = @($est.($nome + "_original"))
    $r = Invoke-Nativo "certutil" @("-setreg", "CA\$nome", (Join-ParaCertutil $orig))
    $lido = @((Get-ItemProperty -Path $chave -Name $nome).$nome)
    if ($r.Rc -eq 0 -and (($lido -join "|") -ceq ($orig -join "|"))) { Write-Linha PASS "REG-$nome" ("restaurado: " + ($lido -join " | ")) }
    else { Write-Linha FAIL "REG-$nome" ("rc=$($r.Rc); relido: " + ($lido -join " | ")) }
  }

  # 3) Online Responder
  if ($est.ocspConfig) {
    $adm = New-Object -ComObject CertAdm.OCSPAdmin
    $adm.GetConfiguration($env:COMPUTERNAME, $true)
    $existe = $false
    foreach ($c in $adm.OCSPCAConfigurationCollection) { if ($c.Identifier -eq $est.ocspConfig) { $existe = $true } }
    if ($existe) {
      $adm.OCSPCAConfigurationCollection.DeleteCAConfiguration($est.ocspConfig)
      $adm.SetConfiguration($env:COMPUTERNAME, $true)
      Write-Linha PASS "OCSP-CONFIG" "configuracao '$($est.ocspConfig)' apagada"
    } else { Write-Linha PASS "OCSP-CONFIG" "configuracao '$($est.ocspConfig)' ja ausente" }
  }
  if ($est.onlineResponderConfigurado) {
    Import-Module ADCSDeployment
    try { Uninstall-AdcsOnlineResponder -Force | Out-Null; Write-Linha PASS "OCSP-FUNCAO" "Uninstall-AdcsOnlineResponder concluido" }
    catch { Write-Linha FAIL "OCSP-FUNCAO" ("Uninstall-AdcsOnlineResponder: " + $_.Exception.Message) }
  }

  # 4) certificados de assinatura OCSP pedidos depois do backup
  $desde = [DateTime]::Parse($est.criado_utc).ToUniversalTime()
  Get-ChildItem Cert:\LocalMachine\My | Where-Object {
    $_.NotBefore.ToUniversalTime() -ge $desde.AddMinutes(-15) -and
    (@($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq "1.3.6.1.5.5.7.3.9" }).Count -gt 0)
  } | ForEach-Object {
    $s = $_.SerialNumber
    Remove-Item -Path $_.PSPath -DeleteKey
    Write-Linha PASS "OCSP-CERT" "certificado de assinatura OCSP serial $s apagado do LocalMachine\My"
  }

  # 5) templates e ACL
  foreach ($t in @($est.templatesAdicionados | Where-Object { $_ })) {
    $r = Invoke-Nativo "certutil" @("-SetCATemplates", ("-" + $t))
    if ($r.Rc -eq 0) { Write-Linha PASS "TPL" "$t retirado da CA" } else { Write-Linha FAIL "TPL" "${t}: certutil -SetCATemplates rc=$($r.Rc)" }
  }
  if ($est.aclAdicionada) {
    $a = $est.aclAdicionada
    if ($a.tinhaOutraAce) { Write-Linha FAIL "ACL-OCSP" "$($a.quem) ja tinha outra ACE em $($a.dn): dsacls /R tiraria as duas; remover Enroll/AutoEnrollment a mao" }
    else {
      $r = Invoke-Nativo "dsacls" @($a.dn, "/R", $a.quem)
      if ($r.Rc -eq 0) { Write-Linha PASS "ACL-OCSP" "ACE de $($a.quem) retirada de $($a.dn)" } else { Write-Linha FAIL "ACL-OCSP" "dsacls /R rc=$($r.Rc)" }
    }
  }

  # CA com o registro original: reinicia e publica a CRL.
  Restart-Service -Name CertSvc -Force
  $ok = $false
  for ($i = 0; $i -lt 30; $i++) { if ((Invoke-Nativo "certutil" @("-ping")).Rc -eq 0) { $ok = $true; break }; Start-Sleep -Seconds 2 }
  if ($ok) { Write-Linha PASS "CERTSVC" "reiniciado, certutil -ping rc=0" } else { Write-Linha FAIL "CERTSVC" "certutil -ping nao respondeu em 60 s" }
  $r = Invoke-Nativo "certutil" @("-crl")
  if ($r.Rc -eq 0) { Write-Linha PASS "CRL" "certutil -crl rc=0" } else { Write-Linha FAIL "CRL" "certutil -crl rc=$($r.Rc)" }

  # 6) IIS e arquivos
  if ($est.doubleEscapingLigado) {
    $r = Invoke-Nativo $AppCmd @("clear", "config", $est.doubleEscapingLigado, "-section:system.webServer/security/requestFiltering", "/commit:apphost")
    if ($r.Rc -eq 0) { Write-Linha PASS "IIS-ESCAPE" "requestFiltering de $($est.doubleEscapingLigado) voltou ao herdado" } else { Write-Linha FAIL "IIS-ESCAPE" "appcmd clear config rc=$($r.Rc)" }
  }
  if ($est.vdirCriado) {
    $r = Invoke-Nativo $AppCmd @("delete", "vdir", $est.vdirCriado)
    if ($r.Rc -eq 0) { Write-Linha PASS "IIS-VDIR" "$($est.vdirCriado) apagado" } else { Write-Linha FAIL "IIS-VDIR" "appcmd delete vdir rc=$($r.Rc)" }
  }
  if ($est.aiaArquivoCriado -and (Test-Path $est.aiaArquivoCriado)) { Remove-Item -Force $est.aiaArquivoCriado; Write-Linha PASS "AIA-ARQUIVO" "$($est.aiaArquivoCriado) apagado" }
  $dir = Join-Path $CertEnroll "m100-f9b"
  if (Test-Path $dir) { Remove-Item -Recurse -Force $dir; Write-Linha PASS "SONDA-DIR" "$dir apagado" }
} catch {
  Write-Linha FAIL "EXCECAO" ($_.Exception.Message + " (linha " + $_.InvocationInfo.ScriptLineNumber + ")")
}

if ($script:Falhas -eq 0) {
  $destino = Join-Path $Pasta ("estado-desfeito-" + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ") + ".json")
  Move-Item -Path $ArqEstado -Destination $destino
  Say "# estado.json arquivado em $destino"
  Say "# confira: powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 (CDP/AIA voltam a so arquivo local)"
}
Say ("# fim adcs-empresa-desfazer-v1 falhas=" + $script:Falhas)
if ($script:Falhas -gt 0) { exit 1 }
exit 0
