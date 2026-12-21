# adcs-empresa-desfazer-v2.ps1 - Missao 100, F-9d (t_9addd02e). ROLLBACK.
#
# Desfaz o que adcs-empresa-v2.ps1 mudou na CA do LAB, lendo o mesmo
# C:\ProgramData\atlas-m100-f9b\estado.json. Carrega as funcoes do
# adcs-empresa-v2.ps1 (dot-source, mesma pasta): uma fonte so para a trava,
# a leitura de certificado e a posse de arquivos.
#
# Regra (F-9c item 2): so desfaz o que tem DONO registrado por este script, e
# so se o atual ainda e o que este script gravou. Mudou fora daqui: FAIL e
# preserva. Cada passo concluido vai para estado.json (desfeito.<passo>), e
# cada leaf revogado tambem: interrompido, o rerun retoma sem repetir.
#
#   LEAFS        revoga (motivo 5) os leafs de teste, conferindo vinculo
#                (arquivo, serial, emissor, banco da CA) e o Disposition antes;
#   OCSP-CONFIG  apaga SO a configuracao criada aqui (e registra o certificado
#                de assinatura dela como nosso);
#   OCSP-FUNCAO  desconfigura o Online Responder SO se foi instalado aqui;
#   OCSP-CERT    apaga SO os certificados de assinatura com dono registrado e
#                ausentes do LocalMachine\My original (nada por EKU ou data);
#   TEMPLATES    tira os templates nossos que nao estavam no original;
#   ACL          tira SO a ACE Enroll concedida (RemoveAccessRuleSpecific) e
#                confere que a DACL relida e a anterior menos ela;
#   REGISTRO     restaura CRLPublicationURLs/CACertPublicationURLs SO se o
#                atual e o gravado aqui;
#   CERTSVC-CRL  restart do CertSvc (se o registro voltou) e certutil -crl;
#   IIS-ESCAPE   volta SO o atributo allowDoubleEscaping para false;
#   IIS-VDIR     apaga o diretorio virtual SO se criado aqui;
#   ARQUIVOS     apaga o que criou, restaura o original do que sobrescreveu;
#   DIRS         apaga a pasta m100-f9b SO se criada aqui e vazia.
#
# Uso, no DC01, PowerShell como administrador do dominio:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-desfazer-v2.ps1 -CaSha256 <sha256 da CA>
# rc: 0 = tudo desfeito; 1 = algum passo falhou (estado.json fica, o rerun
# retoma); 2 = uso/pre-condicao/trava (nada escrito).
param([string]$CaSha256 = "", [switch]$ManterLeafs)

# Lido ANTES do dot-source: dentro dele o $MyInvocation e o da biblioteca.
$script:SouDotSource = ($MyInvocation.InvocationName -eq ".")
$ErrorActionPreference = "Stop"
$lib = Join-Path $PSScriptRoot "adcs-empresa-v2.ps1"
if (-not (Test-Path -LiteralPath $lib)) { [Console]::Out.WriteLine("uso: adcs-empresa-v2.ps1 tem de estar na mesma pasta"); exit 2 }
. $lib -CaSha256 $CaSha256
$script:RevogouAgora = $false

function Get-Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }

function Invoke-Passo([string]$Nome, $Est, [scriptblock]$Corpo) {
  $feito = Get-Mapa $Est "desfeito" $Nome
  if ($feito) { Write-Linha PASS $Nome "ja desfeito em $feito (retomada, nada repetido)"; return }
  $antes = $script:Falhas
  try { & $Corpo } catch { Write-Linha FAIL $Nome ($_.Exception.Message + " (linha " + $_.InvocationInfo.ScriptLineNumber + ")") }
  if ($script:Falhas -eq $antes) { Set-Mapa $Est "desfeito" $Nome (Get-Utc); Save-Estado $Est }
}

function Undo-Leafs($Est, $F) {
  if ($null -eq $Est.leafs) { Write-Linha PASS "LEAFS" "nenhum leaf registrado"; return }
  foreach ($p in $Est.leafs.PSObject.Properties) {
    $reg = $p.Value
    if ($reg.revogado_utc -or $reg.desfazer_revogado_utc) { Write-Linha PASS "LEAF" "$($reg.cn) serial $($reg.serial) ja revogado (registro)"; continue }
    if ("$($reg.situacao)" -ne "emitido") { Write-Linha FAIL "LEAF" "$($reg.cn) ficou '$($reg.situacao)' (rodada interrompida): conferir o banco da CA a mao"; continue }
    try { $conf = Confirm-LeafRegistrado $p.Name $reg $F.Ca $F.CaDer } catch { Write-Linha FAIL "LEAF" $_.Exception.Message; continue }
    switch (Get-AcaoRevogar $conf.Linha) {
      "ja-revogado" { Set-Campo $reg "desfazer_revogado_utc" ("banco da CA: " + $conf.Linha.RevogadoEm); Save-Estado $Est; Write-Linha PASS "LEAF" "$($reg.cn) serial $($reg.serial) ja revogado no banco da CA (sem novo -revoke)" }
      "revogar" {
        Set-Campo $Est "desfazerCrlPendente" $true; Save-Estado $Est
        $r = Invoke-Nativo "certutil" @("-config", $F.Ca.Config, "-revoke", $reg.serial, "5")
        $l2 = Get-LinhaCa $F.Ca.Config $reg.requestId
        if ($r.Rc -eq 0 -and (Get-AcaoRevogar $l2) -eq "ja-revogado") {
          Set-Campo $reg "desfazer_revogado_utc" (Get-Utc); Save-Estado $Est; $script:RevogouAgora = $true
          Write-Linha PASS "LEAF" "$($reg.cn) serial $($reg.serial) revogado (motivo 5); banco da CA relido: Disposition=21"
        } else { Write-Linha FAIL "LEAF" "$($reg.cn) serial $($reg.serial): certutil -revoke rc=$($r.Rc); Disposition relida=$($l2.Disposicao)" }
      }
      default { Write-Linha FAIL "LEAF" "$($reg.cn): banco da CA Disposition=$($conf.Linha.Disposicao): nada feito" }
    }
  }
}

function Undo-OcspConfig($Est) {
  if (-not $Est.ocspConfigCriada) { Write-Linha PASS "OCSP-CONFIG" "nenhuma configuracao criada por este script"; return }
  if (@($Est.ocsp_configs_original) -contains "$($Est.ocspConfig)") { Write-Linha FAIL "OCSP-CONFIG" "'$($Est.ocspConfig)' ja existia no original: nao e nossa, preservada"; return }
  $adm = New-Object -ComObject CertAdm.OCSPAdmin
  $adm.GetConfiguration($env:COMPUTERNAME, $true)
  $cfg = $null
  foreach ($c in $adm.OCSPCAConfigurationCollection) { if ("$($c.Identifier)" -ceq "$($Est.ocspConfig)") { $cfg = $c } }
  if ($null -eq $cfg) { Write-Linha PASS "OCSP-CONFIG" "configuracao '$($Est.ocspConfig)' ja ausente"; return }
  if ($cfg.SigningCertificate) {
    $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [byte[]]$cfg.SigningCertificate)
    Add-OcspAssinaturaDona $Est $x.Thumbprint
  }
  $adm.OCSPCAConfigurationCollection.DeleteCAConfiguration($Est.ocspConfig)
  $adm.SetConfiguration($env:COMPUTERNAME, $true)
  Write-Linha PASS "OCSP-CONFIG" "configuracao '$($Est.ocspConfig)' apagada"
}

function Undo-OcspFuncao($Est) {
  if (-not $Est.onlineResponderInstalado -or $Est.ocsp_app_original) { Write-Linha PASS "OCSP-FUNCAO" "Online Responder nao foi configurado por este script: mantido"; return }
  Import-Module ADCSDeployment
  Uninstall-AdcsOnlineResponder -Force | Out-Null
  Write-Linha PASS "OCSP-FUNCAO" "Uninstall-AdcsOnlineResponder concluido"
}

function Undo-OcspCerts($Est, $F) {
  $presentes = @(Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { $_.Thumbprint })
  $plano = @(Get-PlanoRemocaoOcsp $presentes @($Est.my_original) @($Est.ocspAssinaturas))
  foreach ($t in $plano) {
    $c = Get-Item -LiteralPath ("Cert:\LocalMachine\My\" + $t)
    if ((Get-CertNomes $c.RawData).Emissor -ne $F.CaSujeitoHex) { Write-Linha FAIL "OCSP-CERT" "$t tem dono registrado mas outro emissor: preservado"; continue }
    Remove-Item -LiteralPath $c.PSPath -DeleteKey
    Write-Linha PASS "OCSP-CERT" "certificado de assinatura OCSP $t (dono: configuracao '$($Est.ocspConfig)') apagado com a chave"
  }
  $outros = @($presentes | Where-Object { $plano -notcontains $_.ToUpperInvariant() }).Count
  Write-Linha PASS "OCSP-CERT" "$($plano.Count) apagado(s) com dono; $outros certificado(s) do LocalMachine\My preservados sem tocar"
}

function Undo-Templates($Est) {
  $plano = @(Get-PlanoTemplates (Get-CaTemplates) @($Est.templates_original) $script:TemplatesNossos)
  if ($plano.Count -eq 0) { Write-Linha PASS "TEMPLATES" "nenhum template nosso fora do original"; return }
  foreach ($t in $plano) {
    $r = Invoke-Nativo "certutil" @("-SetCATemplates", ("-" + $t))
    if ($r.Rc -eq 0) { Write-Linha PASS "TEMPLATES" "$t retirado da CA (nao estava em templates_original)" } else { Write-Linha FAIL "TEMPLATES" "${t}: certutil -SetCATemplates rc=$($r.Rc)" }
  }
}

function Undo-Acl($Est) {
  $a = $Est.acl
  if ($null -eq $a) { Write-Linha PASS "ACL" "nenhuma ACE concedida por este script"; return }
  $lido = Read-SddlTemplate $a.dn
  if (@(Get-AcesDacl $lido.Sddl) -notcontains "$($a.ace)") { Write-Linha PASS "ACL" "ACE $($a.ace) ja ausente de $($a.dn)"; return }
  $lido.De.psbase.ObjectSecurity.RemoveAccessRuleSpecific((Get-RegraEnroll $a.sid))
  $lido.De.psbase.CommitChanges()
  $depois = (Read-SddlTemplate $a.dn).Sddl
  if (Test-DaclDiferencaUmaAce $depois $lido.Sddl $a.ace) { Write-Linha PASS "ACL" "so a ACE $($a.ace) retirada de $($a.dn); vizinhas intactas" }
  else { Write-Linha FAIL "ACL" "DACL relida nao e a anterior menos so a ACE $($a.ace): conferir a mao" }
}

function Undo-Registro($Est, $F) {
  foreach ($nome in @("CRLPublicationURLs", "CACertPublicationURLs")) {
    $orig = @($Est.($nome + "_original"))
    $grav = @($Est.($nome + "_gravado") | Where-Object { $_ })
    $atual = @((Get-ItemProperty -Path $F.Ca.Chave -Name $nome).$nome)
    if (Test-ListaIgual $atual $orig) { Write-Linha PASS "REG-$nome" "ja no original"; continue }
    if ($grav.Count -eq 0 -or -not (Test-ListaIgual $atual $grav)) { Write-Linha FAIL "REG-$nome" ("atual nao e o gravado por este script (mudou fora daqui): preservado; atual: " + ($atual -join " | ")); continue }
    Set-Campo $Est "desfazerRestartPendente" $true; Set-Campo $Est "desfazerCrlPendente" $true; Save-Estado $Est
    $r = Invoke-Nativo "certutil" @("-setreg", "CA\$nome", (Join-ParaCertutil $orig))
    $lido = @((Get-ItemProperty -Path $F.Ca.Chave -Name $nome).$nome)
    if ($r.Rc -eq 0 -and (Test-ListaIgual $lido $orig)) { Write-Linha PASS "REG-$nome" ("restaurado: " + ($lido -join " | ")) }
    else { Write-Linha FAIL "REG-$nome" ("rc=$($r.Rc); relido: " + ($lido -join " | ")) }
  }
}

function Undo-CertSvcCrl($Est) {
  if (-not $Est.desfazerRestartPendente -and -not $Est.desfazerCrlPendente) { Write-Linha PASS "CERTSVC-CRL" "registro e leafs sem mudanca nesta volta: CertSvc NAO reiniciado"; return }
  if ($Est.desfazerRestartPendente) {
    Restart-Service -Name CertSvc -Force
    $ok = $false
    for ($i = 0; $i -lt 30; $i++) { if ((Invoke-Nativo "certutil" @("-ping")).Rc -eq 0) { $ok = $true; break }; Start-Sleep -Seconds 2 }
    if (-not $ok) { Write-Linha FAIL "CERTSVC-CRL" "certutil -ping nao respondeu em 60 s"; return }
    Set-Campo $Est "desfazerRestartPendente" $false; Save-Estado $Est
    Write-Linha PASS "CERTSVC-CRL" "CertSvc reiniciado, certutil -ping rc=0"
  }
  $r = Invoke-Nativo "certutil" @("-crl")
  if ($r.Rc -ne 0) { Write-Linha FAIL "CERTSVC-CRL" "certutil -crl rc=$($r.Rc)"; return }
  Set-Campo $Est "desfazerCrlPendente" $false; Save-Estado $Est
  Write-Linha PASS "CERTSVC-CRL" "certutil -crl rc=0"
}

function Undo-IisEscape($Est) {
  $d = $Est.doubleEscaping
  if ($null -eq $d) { Write-Linha PASS "IIS-ESCAPE" "allowDoubleEscaping nao foi mudado por este script"; return }
  $r = Invoke-Nativo $script:AppCmd @("list", "config", $d.vdir, "-section:system.webServer/security/requestFiltering")
  if ($r.Rc -ne 0) { Write-Linha FAIL "IIS-ESCAPE" "leitura rc=$($r.Rc): nada alterado"; return }
  if (($r.Saida -join " ") -notmatch 'allowDoubleEscaping="true"') { Write-Linha PASS "IIS-ESCAPE" "allowDoubleEscaping ja nao e true em $($d.vdir)"; return }
  $r = Invoke-Nativo $script:AppCmd @("set", "config", $d.vdir, "-section:system.webServer/security/requestFiltering", ("/allowDoubleEscaping:" + $d.anterior), "/commit:apphost")
  if ($r.Rc -eq 0) { Write-Linha PASS "IIS-ESCAPE" "so o atributo allowDoubleEscaping voltou para $($d.anterior) em $($d.vdir) (resto da secao intacto)" }
  else { Write-Linha FAIL "IIS-ESCAPE" "appcmd set config rc=$($r.Rc)" }
}

function Undo-IisVdir($Est) {
  if (-not $Est.vdirCriado) { Write-Linha PASS "IIS-VDIR" "diretorio virtual nao foi criado por este script: mantido"; return }
  $r = Invoke-Nativo $script:AppCmd @("list", "vdir", $Est.vdirCriado)
  if (@($r.Saida | Where-Object { $_ -match "^VDIR" }).Count -eq 0) { Write-Linha PASS "IIS-VDIR" "$($Est.vdirCriado) ja ausente"; return }
  $r = Invoke-Nativo $script:AppCmd @("delete", "vdir", $Est.vdirCriado)
  if ($r.Rc -eq 0) { Write-Linha PASS "IIS-VDIR" "$($Est.vdirCriado) apagado" } else { Write-Linha FAIL "IIS-VDIR" "appcmd delete vdir rc=$($r.Rc)" }
}

function Undo-Arquivos($Est) {
  if ($null -eq $Est.arquivos) { Write-Linha PASS "ARQUIVOS" "nenhum arquivo registrado"; return }
  foreach ($p in $Est.arquivos.PSObject.Properties) {
    try { Write-Linha PASS "ARQUIVO" ("$($p.Name) $($p.Value.caminho): " + (Undo-ArquivoPossuido $p.Value)) }
    catch { Write-Linha FAIL "ARQUIVO" ("$($p.Name): " + $_.Exception.Message) }
  }
}

function Undo-Dirs($Est) {
  if ($null -eq $Est.dirs) { Write-Linha PASS "DIRS" "nenhuma pasta registrada"; return }
  foreach ($p in $Est.dirs.PSObject.Properties) {
    try { Write-Linha PASS "DIR" ("$($p.Value.caminho): " + (Undo-DirPossuido $p.Value)) }
    catch { Write-Linha FAIL "DIR" $_.Exception.Message }
  }
}

# Dot-source (teste offline) carrega so as funcoes.
if ($script:SouDotSource) { return }

Say ("# adcs-empresa-desfazer-v2 host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Utc))
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say "uso: rode em PowerShell como administrador"; exit 2
}
if (-not (Test-Path -LiteralPath $script:ArqEstado)) { Say "nada a desfazer: $($script:ArqEstado) ausente (o adcs-empresa-v2 nunca mudou esta CA)"; exit 0 }
$f = Assert-AlvoDoLab
$est = $f.Estado

if (-not $ManterLeafs) { Invoke-Passo "LEAFS" $est { Undo-Leafs $est $f } }
Invoke-Passo "OCSP-CONFIG" $est { Undo-OcspConfig $est }
Invoke-Passo "OCSP-FUNCAO" $est { Undo-OcspFuncao $est }
Invoke-Passo "OCSP-CERT" $est { Undo-OcspCerts $est $f }
Invoke-Passo "TEMPLATES" $est { Undo-Templates $est }
Invoke-Passo "ACL" $est { Undo-Acl $est }
Invoke-Passo "REGISTRO" $est { Undo-Registro $est $f }
Invoke-Passo "CERTSVC-CRL" $est { Undo-CertSvcCrl $est }
Invoke-Passo "IIS-ESCAPE" $est { Undo-IisEscape $est }
Invoke-Passo "IIS-VDIR" $est { Undo-IisVdir $est }
Invoke-Passo "ARQUIVOS" $est { Undo-Arquivos $est }
Invoke-Passo "DIRS" $est { Undo-Dirs $est }

if ($script:Falhas -eq 0) {
  $destino = Join-Path $script:Pasta ("estado-desfeito-" + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ") + ".json")
  Move-Item -LiteralPath $script:ArqEstado -Destination $destino
  Say "# estado.json arquivado em $destino"
  Say "# confira: powershell -ExecutionPolicy Bypass -File .\sondar-adcs-v1.ps1 (CDP/AIA voltam ao original)"
}
Say ("# fim adcs-empresa-desfazer-v2 falhas=" + $script:Falhas)
if ($script:Falhas -gt 0) { exit 1 }
exit 0
