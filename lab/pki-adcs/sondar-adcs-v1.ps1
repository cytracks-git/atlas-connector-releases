# sondar-adcs-v1.ps1 - Missao 100, F-9 (t_d24195d1). SOMENTE LEITURA.
#
# Mede o que a AD CS do DC prove ao cliente: pontos de publicacao de CRL (CDP)
# e de AIA/OCSP configurados na CA, se o Online Responder (OCSP) esta
# instalado, e a verificacao de um certificado emitido com busca real de URL
# (certutil -verify -urlfetch), que segue CDP, AIA e OCSP como um cliente.
#
# NAO ALTERA NADA NA CA NEM NO HOST: sem Set-*, Install-*, New-Item; sem
# certutil -setreg, -crl, -submit, -accept, -importpfx, -repairstore. So
# -getreg, -verify -urlfetch, Get-WindowsFeature, Get-Service e -ca.cert, que
# grava o certificado PUBLICO da CA num arquivo temporario. As duas excecoes
# ao grep de verbos sao deliberadas: New-Object cria so um objeto em memoria, e
# Remove-Item apaga so esse arquivo temporario que o proprio script criou.
#
# Uso, no DC, PowerShell como administrador (o -getreg da CA pede):
#   powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 [-Leaf C:\caminho\leaf.cer]
# Sem -Leaf, mede so a configuracao da CA. Nenhum segredo e impresso.
param([string]$Leaf = "")

$ErrorActionPreference = "Continue"
Write-Output ("# sondar-adcs-v1 host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))

Write-Output "== 1 CA ativa"
& certutil -getreg CA\Active 2>&1 | Select-String -Pattern "Active|REG_" | ForEach-Object { $_.Line.Trim() }

Write-Output "== 2 CDP: CRLPublicationURLs (o que entra no leaf como CRL Distribution Points)"
& certutil -getreg CA\CRLPublicationURLs 2>&1 | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }

Write-Output "== 3 AIA: CACertPublicationURLs (flag 32 = URL de OCSP no AIA)"
& certutil -getreg CA\CACertPublicationURLs 2>&1 | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }

Write-Output "== 4 periodo da CRL"
foreach ($k in @("CRLPeriod", "CRLPeriodUnits", "CRLDeltaPeriod", "CRLDeltaPeriodUnits")) {
  & certutil -getreg ("CA\" + $k) 2>&1 | Select-String -Pattern ($k + " REG_") | ForEach-Object { $_.Line.Trim() }
}

Write-Output "== 5 Online Responder (OCSP) instalado?"
$f = Get-WindowsFeature -Name ADCS-Online-Cert -ErrorAction SilentlyContinue
if ($f) { Write-Output ("ADCS-Online-Cert InstallState=" + $f.InstallState) } else { Write-Output "Get-WindowsFeature indisponivel: NAO MEDIDO" }
$svc = Get-Service -Name OCSPSvc -ErrorAction SilentlyContinue
if ($svc) { Write-Output ("OCSPSvc Status=" + $svc.Status) } else { Write-Output "OCSPSvc: servico ausente" }

Write-Output "== 6 certificado da CA (publico)"
$tmp = Join-Path $env:TEMP ("m100f9-ca-" + [guid]::NewGuid().ToString("N") + ".cer")
& certutil -ca.cert $tmp 2>&1 | Out-Null
if (Test-Path $tmp) {
  $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($tmp)
  Write-Output ("CA subject=" + $c.Subject)
  Write-Output ("CA sha256=" + ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)) -replace "-", ":"))
  Remove-Item $tmp -Force
} else { Write-Output "certutil -ca.cert falhou: NAO MEDIDO" }

if ($Leaf -ne "") {
  Write-Output ("== 7 certutil -verify -urlfetch " + $Leaf + " (segue CDP, AIA e OCSP como cliente)")
  & certutil -verify -urlfetch $Leaf 2>&1 | Select-String -Pattern "CRL|OCSP|Certificate AIA|Verified|Revocation|revoked|ERROR|CERT_TRUST|Leaf certificate|----------------" |
    ForEach-Object { $_.Line.Trim() }
} else {
  Write-Output "== 7 sem -Leaf: verificacao de leaf NAO MEDIDA nesta rodada"
}
Write-Output "# fim sondar-adcs-v1 (nada foi alterado)"
