# adcs-ocsp-v1.ps1 - OCSP no ADCS do LAB (t_3ae6ab3c), condicoes 1 a 5 do parecer
# CISO (PARECER-CISO-OCSP.md, PR 2689). SO no DC01 do lab. Usa as funcoes do
# adcs-empresa-v3.ps1 (v3.2, sem mudanca) e um estado proprio. Um passo por vez,
# cada um exige o anterior concluido; passo interrompido NAO repete, so desfaz:
#   Estado       so le
#   Publicar     publica o modelo OCSPResponseSigning na CA (nada de ACL)
#   Configurar   cria a configuracao de revogacao desta CA no Online Responder ja
#                instalado e confere o certificado delegado e a chave dele
#   Aia          acrescenta so a URI OCSP ao AIA; exige -ProvaLinApp01, a linha
#                PROVA da sonda-ocsp-direta.sh rodada na lin-app01
#   EmitirTeste  folha nova com a URI conferida   Revogar  revoga so essa folha
# Uso: powershell -ExecutionPolicy Bypass -File .\adcs-ocsp-v1.ps1 -Acao Publicar
#   -CaSha256 <pin da WIN-APP02> -ManifestoSha256 <sha256> -JanelaConfirmada (APLICAR-OCSP.md)
# rc: 0 relido conforme; 1 divergencia, parado; 2 recusado antes de escrever; 3 falta prova.
param(
  [ValidateSet("Estado", "Publicar", "Configurar", "Aia", "EmitirTeste", "Revogar")][string]$Acao = "Estado",
  [string]$CaSha256 = "", [string]$ManifestoSha256 = "", [string]$ProvaLinApp01 = "", [switch]$JanelaConfirmada
)
$ErrorActionPreference = "Stop"
# O dot-source do v3 redefine $Acao e $CaSha256: guardar antes.
$script:OcspAcao = $Acao; $script:OcspPin = $CaSha256; $script:OcspProva = $ProvaLinApp01; $script:OcspJanela = [bool]$JanelaConfirmada
$script:OcspSo = ($MyInvocation.InvocationName -eq ".")
function Test-Manifesto([string]$Dir, [string]$Esperado) {
  $m = Join-Path $Dir "SHA256SUMS"
  if ($Esperado -notmatch "^[0-9A-Fa-f]{64}$") { return "sem -ManifestoSha256 do manifesto aprovado" }
  if (-not (Test-Path -LiteralPath $m -PathType Leaf) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $m).Hash -ne $Esperado) { return "SHA256SUMS ausente ou diferente do aprovado" }
  foreach ($a in @("adcs-empresa-v3.ps1", "adcs-ocsp-v1.ps1", "adcs-ocsp-desfazer-v1.ps1", "sonda-ocsp-direta.sh", "sonda-pki.sh")) {
    $l = @(Get-Content -LiteralPath $m | Where-Object { $_ -cmatch ("^[0-9a-f]{64}  lab/pki-adcs/" + [regex]::Escape($a) + "$") })
    $p = Join-Path $Dir $a
    if ($l.Count -ne 1 -or -not (Test-Path -LiteralPath $p -PathType Leaf) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash -ne $l[0].Substring(0, 64)) { "$a nao confere com o manifesto" }
  }
}
$div = @(Test-Manifesto $PSScriptRoot $ManifestoSha256)
if ($div.Count -gt 0) { $div | ForEach-Object { [Console]::Out.WriteLine("RECUSADO   MANIFESTO      $_") }; exit 2 }
. (Join-Path $PSScriptRoot "adcs-empresa-v3.ps1") -Acao Estado -CaSha256 $CaSha256
$script:ArqF9g = $script:ArqEstado; $script:VersaoF9g = $script:Versao
$script:Versao = "ocsp-v1"; $script:LeafCn = "m100-ocsp-teste.delinea.lab"
$script:Pasta = Join-Path $env:ProgramData "atlas-m100-ocsp"; $script:ArqEstado = Join-Path $script:Pasta "estado.json"
$script:OcspTrava = Join-Path $PSScriptRoot "ocsp.trava"; $script:OcspId = "atlas-m100-ocsp"; $script:OcspModelo = "OCSPResponseSigning"
$script:OcspUri = "http://dc01.delinea.lab/ocsp"; $script:EntradaOcsp = "32:" + $script:OcspUri   # 32 = CSURL_ADDTOCERTOCSP
$script:OidEkuOcsp = "1.3.6.1.5.5.7.3.9"
# SigningFlags (certadm.h): SILENT 1, AUTORENEWAL 4, ISSUER_ISCA 8, AUTODISCOVER 0x10,
# KEYHASH 0x40, AUTOENROLLMENT 0x200. Sem USE_CACERT (2): a CA nao assina OCSP.
$script:OcspFlags = 0x25D
$script:OcspKsp = "Microsoft Software Key Storage Provider"   # o unico cuja exclusao Get-PresencaChave confere
$script:Passos = @{ Publicar = @("", "publicando", "publicado"); Configurar = @("publicado", "configurando", "configurado"); Aia = @("configurado", "gravando-aia", "aia")
  EmitirTeste = @("aia", "emitindo", "emitido"); Revogar = @("emitido", "revogando", "revogado") }
# O v3 recusa toda URL web que nao e a dele; aqui UMA entrada OCSP exata passa no AIA.
$script:PublicacaoV3 = ${function:Test-Publicacao}
function Test-Publicacao([string[]]$Atual, [string]$Desejada) {
  $resto = @($Atual)
  if ($Desejada -ceq $script:EntradaAia -and @($resto -ceq $script:EntradaOcsp).Count -eq 1) { $resto = @($resto -cne $script:EntradaOcsp) }
  & $script:PublicacaoV3 $resto $Desejada
}
# --- funcoes puras: devolvem divergencias, vazio = conforme ---
function New-X509([byte[]]$Der) { New-Object Security.Cryptography.X509Certificates.X509Certificate2(, $Der) }
function Test-AssinaturaDer([byte[]]$Der, [byte[]]$CaDer) {
  # SIGNED { tbs, algoritmo, BIT STRING } de certificado ou CRL, RSA com SHA-2, contra a CA.
  $o = Read-DerTlv $Der 0; $f = Get-DerFilhos $Der $o.Ini $o.Fim
  $h = @{ "2A864886F70D01010B" = "SHA256"; "2A864886F70D01010C" = "SHA384"; "2A864886F70D01010D" = "SHA512" }[(ConvertTo-HexDer (Get-DerBytes $Der (Get-DerFilhos $Der $f[1].Ini $f[1].Fim)[0]))]
  if (-not $h) { return $false }
  $tbs = [byte[]]$Der[$o.Ini..($f[0].Fim - 1)]; $sig = [byte[]]$Der[($f[2].Ini + 1)..($f[2].Fim - 1)]
  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey((New-X509 $CaDer))
  $rsa.VerifyData($tbs, $sig, (New-Object Security.Cryptography.HashAlgorithmName($h)), [Security.Cryptography.RSASignaturePadding]::Pkcs1)
}
function Test-CrlVigente([byte[]]$Crl, [byte[]]$CaDer) {
  Test-CrlDaCa $Crl $CaDer
  if (-not (Test-AssinaturaDer $Crl $CaDer)) { "assinatura da CRL base nao e da CA" }
  $o = Read-DerTlv $Crl 0; $t = (Get-DerFilhos $Crl $o.Ini $o.Fim)[0]
  $q = @(foreach ($x in (Get-DerFilhos $Crl $t.Ini $t.Fim)) {
      if ($x.Tag -ne 0x17 -and $x.Tag -ne 0x18) { continue }
      $s = [Text.Encoding]::ASCII.GetString((Get-DerBytes $Crl $x)); if ($x.Tag -eq 0x17) { $s = $(if ([int]$s.Substring(0, 2) -lt 50) { "20" } else { "19" }) + $s }
      [DateTime]::ParseExact($s, "yyyyMMddHHmmss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]"AssumeUniversal, AdjustToUniversal") })
  $agora = [DateTime]::UtcNow
  if ($q.Count -ne 2 -or $q[0] -gt $agora.AddMinutes(5) -or $q[1] -le $agora) { "CRL base nao vigente" }
}
function Get-Ekus($X) { foreach ($e in $X.Extensions) { if ($e -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) { foreach ($o in $e.EnhancedKeyUsages) { $o.Value } } } }
function Test-CertOcsp([byte[]]$Der, [byte[]]$CaDer) {
  $x = New-X509 $Der; $n = Get-CertNomes $Der; $c = Get-CertNomes $CaDer; $agora = Get-Date
  if (-not (Test-AssinaturaDer $Der $CaDer)) { "assinatura do delegado nao e da CA" }
  if ($n.Emissor -ne $c.Sujeito -or $n.Aki -eq "" -or $n.Aki -ne $c.Ski) { "delegado nao foi emitido diretamente pela CA" }
  if ((@(Get-Ekus $x) -join ",") -cne $script:OidEkuOcsp) { "EKU do delegado nao e so id-kp-OCSPSigning" }
  if ($x.NotBefore -gt $agora -or $x.NotAfter -le $agora) { "delegado fora da validade" }
}
function Test-Modelo($M) {
  # So DC01$, Domain/Enterprise Admins, SYSTEM e Administradores: o que um grupo
  # amplo ganhar por heranca aparece como regra dele e recusa.
  $base = $M.Maquina -replace "-\d+$", ""; $adm = @("$base-512", "$base-519", "S-1-5-18", "S-1-5-32-544"); $nulo = [guid]::Empty.ToString(); $tem = $false
  if ($adm -cnotcontains $M.Dono) { "modelo: dono inesperado $($M.Dono)" }
  if (@($M.Grupos | Where-Object { $adm -ccontains $_ }).Count -gt 0) { "modelo: DC01 e membro de grupo administrador" }
  foreach ($r in @($M.Regras)) {
    $ext = ($r.Direitos -band 0x100) -ne 0
    $enroll = $ext -and @($nulo, "0e10c968-78fb-11d2-90d4-00c04f79dc55") -contains $r.Objeto; $auto = $ext -and @($nulo, "a05b8cc2-17bc-4802-a710-e7c15ab866a2") -contains $r.Objeto
    if ($r.Tipo -cne "Allow") { if ($enroll -and (@($M.Maquina) + $M.Grupos) -ccontains $r.Sid) { "modelo: Deny de Enroll atinge DC01" }; continue }
    if ($enroll -and $r.Sid -ceq $M.Maquina) { $tem = $true }
    if ($adm -ccontains $r.Sid) { continue }
    if ($enroll -and $r.Sid -cne $M.Maquina) { "modelo: Enroll inesperado para $($r.Sid)" }
    # Create/DeleteChild, Self, WriteProperty, DeleteTree, Delete, WriteDacl, WriteOwner, GENERIC_ALL/WRITE.
    if ($auto -or ($r.Direitos -band 0x500D006B) -ne 0) { "modelo: escrita ou Autoenroll delegado a $($r.Sid)" }
  }
  if (-not $tem) { "modelo: DC01 sem Enroll" }
  if ((@($M.Ekus) -join ",") -cne $script:OidEkuOcsp -or ($M.FlagsChave -band 0x10) -ne 0) { "modelo: EKU ou politica de exportacao da chave inesperada" }
}
function Get-PubHash($Rsa) { $p = $Rsa.ExportParameters($false); Get-Sha256Hex ([byte[]]($p.Modulus + $p.Exponent)) }
function Get-PubDoCert($X) { Get-PubHash ([Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($X)) }
function Test-ChaveOcsp($K) {
  # Custodia: so Allow, so SYSTEM, Administradores e o servico; e o servico tem de
  # conseguir usar a chave (ACE propria com leitura e SID do servico ativo no token).
  if ($K.Exportavel -ne $false -or $K.Maquina -ne $true) { "chave do delegado exportavel ou fora da maquina" }
  if ($K.Provedor -cne $script:OcspKsp) { "chave do delegado em provedor inesperado" }
  if ($K.AclLida -ne $true) { "ACL da chave do delegado nao mensuravel" }
  if (@($K.Regras | Where-Object { $_.Tipo -cne "AccessAllowed" -or @("S-1-5-18", "S-1-5-32-544", $K.SidServico) -cnotcontains $_.Sid }).Count -gt 0) { "chave do delegado acessivel alem do servico OCSPSvc, ou com regra que nao e Allow simples" }
  # GENERIC_READ, GENERIC_ALL ou leitura de dados (0x1).
  if ($K.SidAtivo -ne $true -or @($K.Regras | Where-Object { $_.Sid -ceq $K.SidServico -and ([long]$_.Mascara -band 0x90000001L) -ne 0 }).Count -eq 0) { "servico OCSPSvc sem acesso efetivo a chave do delegado" }
}
function Test-ChaveVinculada($O, $K) {
  # A publica do diario vem do certificado; nome, arquivo e provedor, da chave que casou com ela.
  if ($null -eq $O.chave -or $O.chave.publica -cne $O.publica) { return "chave do delegado sem vinculo no diario" }
  foreach ($n in @("nome", "arquivo", "provedor", "publica")) { if (-not $K.$n -or $K.$n -cne $O.chave.$n) { return "chave do delegado difere da vinculada no diario" } }
}
function Join-Presenca([bool]$NoProvedor, [bool]$NoDisco) { if ($NoProvedor -and $NoDisco) { "presente" } elseif ($NoProvedor -or $NoDisco) { "inconclusiva" } else { "ausente" } }
function Test-Prova([string]$Texto, [string]$Serial, [string]$CaSha) {
  if ($Texto -cnotmatch "^ocsp1;serial=([0-9A-F]+);estado=(good|revoked);raiz=([0-9a-f]{64});medido=([0-9]{1,11});this=([0-9]{1,11});next=([0-9]{1,11})\z") { return "prova da lin-app01 ilegivel" }
  $m = $Matches; $agora = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if ((Format-Serial $m[1]) -ne $Serial -or $m[2] -cne "revoked" -or $m[3] -ne (Format-Sha $CaSha)) { return "prova nao e da folha F-9g revogada sob o pin" }
  # thisUpdate <= medido <= agora < nextUpdate, sem folga de relogio, e medido ha ate 1 h.
  if ([long]$m[5] -gt [long]$m[4] -or [long]$m[4] -gt $agora -or $agora - [long]$m[4] -gt 3600 -or [long]$m[6] -le $agora) { return "prova velha, futura ou resposta fora da validade" }
  ""
}
# --- bordas do Windows (dubles no teste offline) ---
function Get-ModeloOcsp {
  $sid = [Security.Principal.SecurityIdentifier]; $nc = ([ADSI]"LDAP://RootDSE").Properties["configurationNamingContext"].Value
  $t = [ADSI]"LDAP://CN=$($script:OcspModelo),CN=Certificate Templates,CN=Public Key Services,CN=Services,$nc"
  $maq = (New-Object Security.Principal.NTAccount('DELINEA', 'DC01$')).Translate($sid).Value
  $o = [ADSI]"LDAP://<SID=$maq>"; $o.RefreshCache(@("tokenGroups"))
  $regras = foreach ($r in $t.ObjectSecurity.GetAccessRules($true, $true, $sid)) {
    if (($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0) { New-Object PSObject -Property @{ Sid = $r.IdentityReference.Value; Direitos = [int]$r.ActiveDirectoryRights; Objeto = $r.ObjectType.ToString(); Tipo = "$($r.AccessControlType)" } }
  }
  New-Object PSObject -Property @{ Maquina = $maq; Grupos = @($o.Properties["tokenGroups"] | ForEach-Object { (New-Object Security.Principal.SecurityIdentifier([byte[]]$_, 0)).Value }); Dono = $t.ObjectSecurity.GetOwner($sid).Value
    Regras = @($regras); Ekus = @($t.Properties["pKIExtendedKeyUsage"]); FlagsChave = [int]$t.Properties["msPKI-Private-Key-Flag"].Value }
}
function Get-ResponderPronto {
  $s = Get-Service -Name OCSPSvc -ErrorAction SilentlyContinue; $r = Invoke-Nativo $script:AppCmd @("list", "app", "Default Web Site/ocsp")
  if ($null -eq $s -or $s.Status -ne "Running" -or $r.Rc -ne 0 -or @($r.Saida -match '^APP "Default Web Site/ocsp"').Count -ne 1) { "Online Responder sem servico ou app /ocsp: este script nao instala" }
}
function Get-OcspAdmin { $a = New-Object -ComObject CertAdm.OCSPAdmin; $a.GetConfiguration($env:COMPUTERNAME, $true); $a }
function Get-ConfigsOcsp {
  foreach ($c in (Get-OcspAdmin).OCSPCAConfigurationCollection) {
    $p = New-Object -ComObject CertAdm.OCSPPropertyCollection; $p.InitializeFromProperties($c.ProviderProperties)
    New-Object PSObject -Property @{ Id = $c.Identifier; CaSha = (Get-Sha256Hex ([byte[]]$c.CACertificate)); Erro = $c.ErrorCode; Cert = [byte[]]$c.SigningCertificate; Flags = $c.SigningFlags
      Modelo = $c.SigningCertificateTemplate; Crls = @($p.ItemByName("BaseCrlUrls").Value) }
  }
}
function New-ConfigOcsp($Ca, [byte[]]$CaDer, [string]$UrlCrl) {
  $a = Get-OcspAdmin; $c = $a.OCSPCAConfigurationCollection.CreateCAConfiguration($script:OcspId, $CaDer)
  $c.HashAlgorithm = "SHA256"; $c.SigningFlags = $script:OcspFlags; $c.SigningCertificateTemplate = $script:OcspModelo; $c.CAConfig = $Ca.Config; $c.ReminderDuration = 90
  $c.ProviderCLSID = "{4956d17f-88fd-4198-b287-1e6e65883b19}"   # provedor de CRL do Windows
  $p = New-Object -ComObject CertAdm.OCSPPropertyCollection
  [void]$p.CreateProperty("BaseCrlUrls", [string[]]@($UrlCrl)); [void]$p.CreateProperty("RefreshTimeOut", 60000)   # ms
  $c.ProviderProperties = $p.GetAllProperties(); $a.SetConfiguration($env:COMPUTERNAME, $true)
}
function Remove-ConfigOcsp([string]$Id) { $a = Get-OcspAdmin; $a.OCSPCAConfigurationCollection.DeleteCAConfiguration($Id); $a.SetConfiguration($env:COMPUTERNAME, $true) }
function Restart-OcspSvc { Restart-Service -Name OCSPSvc -Force }
function Get-CertsServico([string]$Thumb, [bool]$Remover = $false) {
  # Copias do delegado nos repositorios do servico OCSPSvc. Repositorio ilegivel lanca: nao e ausencia.
  $api = Add-Type -PassThru -Namespace AtlasOcsp -Name Crypt32 -MemberDefinition '[DllImport("crypt32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr CertOpenStore(IntPtr p, uint e, IntPtr h, uint f, string n);'
  foreach ($s in @(Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Cryptography\Services\OcspSvc\SystemCertificates" -ErrorAction Stop)) {
    $flags = 0x54000; if (-not $Remover) { $flags = 0x5C000 }   # SERVICES | OPEN_EXISTING [| READONLY]
    $h = $api::CertOpenStore([IntPtr]10, 0, [IntPtr]::Zero, $flags, "OcspSvc\" + $s.PSChildName); if ($h -eq [IntPtr]::Zero) { throw "repositorio do servico OCSPSvc ilegivel" }
    $st = New-Object Security.Cryptography.X509Certificates.X509Store($h)
    foreach ($c in @($st.Certificates | Where-Object { $_.Thumbprint -eq $Thumb })) { if ($Remover) { $st.Remove($c) } else { $c } }
  }
}
function Remove-CertServico([string]$Thumb) { Get-CertsServico $Thumb $true; if (@(Get-CertsServico $Thumb).Count -gt 0) { throw "certificado do delegado ainda no repositorio do servico" } }
function Get-ChaveOcsp([string]$Thumb) {
  # Chave CNG de cada copia: identificador no provedor, publica, politica e DACL.
  foreach ($c in @(Get-CertsServico $Thumb)) {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c); if ($rsa -isnot [Security.Cryptography.RSACng]) { throw "chave do delegado ausente ou nao CNG" }
    $k = $rsa.Key; $sd = New-Object Security.AccessControl.RawSecurityDescriptor($k.GetProperty("Security Descr", [Enum]::ToObject([Security.Cryptography.CngPropertyOptions], 4)).GetValue(), 0)
    $regras = foreach ($r in $sd.DiscretionaryAcl) {
      $tipo = "$($r.AceType)"; if (($r.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { $tipo = "InheritOnly" }
      New-Object PSObject -Property @{ Sid = "$($r.SecurityIdentifier)"; Tipo = $tipo; Mascara = [long]$r.AccessMask }
    }
    # Sem DACL (ausente ou NULL) o acesso e livre: AclLida falso, nunca "sem regras". ServiceSidType: 1 unrestricted, 3 restricted.
    New-Object PSObject -Property @{ Nome = $k.KeyName; Arquivo = $k.UniqueName; Provedor = $k.Provider.Provider; Publica = (Get-PubHash $rsa); Exportavel = ($k.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None); Maquina = $k.IsMachineKey
      AclLida = ($null -ne $sd.DiscretionaryAcl); Regras = @($regras); SidServico = (New-Object Security.Principal.NTAccount("NT SERVICE\OCSPSvc")).Translate([Security.Principal.SecurityIdentifier]).Value
      SidAtivo = (@(1, 3) -contains (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\OCSPSvc").ServiceSidType) }
  }
}
function Get-PresencaChave($Id) {
  # Pelo identificador persistente, nunca pelo certificado: o provedor e a pasta de chaves
  # de maquina dele tem de concordar. Exists so da falso em "nao existe"; outro erro lanca.
  if ($Id.provedor -cne $script:OcspKsp) { return "inconclusiva" }
  $prov = [Security.Cryptography.CngKey]::Exists($Id.nome, (New-Object Security.Cryptography.CngProvider($Id.provedor)), [Security.Cryptography.CngKeyOpenOptions]"MachineKey, Silent")
  Join-Presenca $prov (@(Get-ChildItem -Force -LiteralPath (Join-Path $env:ProgramData "Microsoft\Crypto\Keys") -ErrorAction Stop | Where-Object { $_.Name -eq $Id.arquivo }).Count -gt 0)
}
function Remove-ChaveOcsp($Id) {
  # Confere a publica na MESMA chave aberta que apaga. Delete lanca se o provedor recusar.
  $k = [Security.Cryptography.CngKey]::Open($Id.nome, (New-Object Security.Cryptography.CngProvider($Id.provedor)), [Security.Cryptography.CngKeyOpenOptions]"MachineKey, Silent")
  $rsa = New-Object Security.Cryptography.RSACng($k); try { $pub = Get-PubHash $rsa } finally { $rsa.Dispose() }
  if ($k.UniqueName -cne $Id.arquivo -or $pub -cne $Id.publica) { $k.Dispose(); return $false }
  $k.Delete(); $true
}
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
# --- leitura da chave: erro ou copia ambigua vira $null, e quem chama para ---
function Invoke-NaChave([scriptblock]$Corpo) { try { $r = @(& $Corpo) } catch { Say "# chave: $(Format-Excecao $_)"; return }; $r }
function Get-RetratoChave($K) {
  # Identidade completa e custodia, em texto de ordem fixa: o que diferir aqui e outra chave ou outra custodia.
  $v = @(foreach ($n in @("Provedor", "Nome", "Arquivo", "Publica", "Maquina", "Exportavel", "AclLida", "SidServico", "SidAtivo")) { "$n=$($K.$n)" }) + @(foreach ($r in @($K.Regras)) { "$($r.Sid),$($r.Tipo),$($r.Mascara)" })
  ConvertTo-Json -Compress ([string[]]$v)
}
function Get-ChaveLida([string]$Thumb) {
  # Copias iguais em tudo valem por uma, e conferir a custodia de uma confere a de todas.
  # Divergiu, nenhuma e escolhida: a ordem da enumeracao nao decide. Comparacao ordinal.
  $k = @(Invoke-NaChave { Get-ChaveOcsp $Thumb } | Where-Object { $_ }); if ($k.Count -eq 0) { return }
  $r = @($k | ForEach-Object { Get-RetratoChave $_ })
  if (@($r | Where-Object { -not [string]::Equals($_, $r[0], [StringComparison]::Ordinal) }).Count -gt 0) { Say "# chave: $($k.Count) copias do delegado divergem em identidade ou custodia"; return }
  $k[0]
}
function Get-DelegadosVivos([string]$Config) { foreach ($der in @(Get-CertsVivos $Config)) { if (@(Get-Ekus (New-X509 $der)) -ccontains $script:OidEkuOcsp) { Get-Sha256Hex $der } } }
function Set-VinculoChave($Est, $K) {
  # So entra no diario a chave cuja publica e a do certificado ja vinculado.
  if ($null -eq $K -or $null -ne $Est.ocsp.chave -or $K.Publica -cne $Est.ocsp.publica) { return }
  $Est.ocsp.chave = New-Object PSObject -Property @{ nome = $K.Nome; arquivo = $K.Arquivo; provedor = $K.Provedor; publica = $K.Publica }; Save-Fase $Est
}
# --- estado, diario e contexto ---
function Save-Fase($Est, [string]$Fase) {
  # Pasta conferida a CADA gravacao; Save-Estado confere o arquivo depois da troca.
  $script:Mutou = $true; if ($Fase) { $Est.fase = $Fase }
  foreach ($x in @(Test-RegrasAcl (Get-AclLocal $script:Pasta) "pasta de estado")) { throw $x }
  Save-Estado $Est
}
function Get-Recurso($Ca, [string]$Nome) {
  if ($Nome -ceq "CATemplates") { return , [string[]]@(Get-CaTemplates | Sort-Object) }
  if ($Nome -ceq "ConfigOcsp") { return , [string[]]@(Get-ConfigsOcsp | ForEach-Object { $_.Id } | Sort-Object) }
  , [string[]]@($Ca.Aia)
}
function Get-AlvoOcsp([string]$Nome, [string[]]$Original) {
  if ($Nome -ceq "CACertPublicationURLs") { return , [string[]](@($Original) + $script:EntradaOcsp) }
  , [string[]]@(@($Original) + $(if ($Nome -ceq "CATemplates") { $script:OcspModelo } else { $script:OcspId }) | Where-Object { $_ } | Sort-Object)
}
function Test-EstadoOcsp($Est) {
  if ((@($Est.valores | ForEach-Object { $_.nome }) -join ",") -cne "CATemplates,ConfigOcsp,CACertPublicationURLs") { return "estado.json: recursos inesperados" }
  foreach ($v in @($Est.valores)) { if (-not (Test-ListaIgual @($v.gravado) (Get-AlvoOcsp $v.nome @($v.original)))) { "estado.json: $($v.nome) gravado difere do alvo recalculado" } }
  if ($null -eq $Est.delegados -or @($Est.delegados | Where-Object { $_ -cnotmatch "^([0-9A-F]{2}:){31}[0-9A-F]{2}$" }).Count -gt 0) { "estado.json: lista de delegados anteriores ilegivel" }
}
function Test-Recursos($Est, $Ca) {
  if ($null -eq $Est) {
    if (@(Get-CaTemplates) -contains $script:OcspModelo) { "modelo OCSP ja publicado sem estado deste script" }
    if (@(Get-ConfigsOcsp).Count -gt 0) { "responder ja tem configuracao de revogacao" }
    if (@($Ca.Aia) -ccontains $script:EntradaOcsp) { "AIA ja tem a URI OCSP" }
    return
  }
  Test-EstadoOcsp $Est
  foreach ($v in @($Est.valores)) {
    $campo = $(if ("$($v.situacao)" -ceq "gravado") { "gravado" } else { "original" })
    if (-not (Test-ListaIgual (Get-Recurso $Ca $v.nome) @($v.$campo))) { "$($v.nome) fora do valor registrado: mudanca de terceiro" }
  }
}
function Test-ConfigNossa($Ca, [byte[]]$CaDer) {
  $c = @(Get-ConfigsOcsp)
  if ($c.Count -ne 1 -or $c[0].Id -cne $script:OcspId -or $c[0].CaSha -ne (Get-Sha256Hex $CaDer) -or $c[0].Flags -ne $script:OcspFlags -or $c[0].Modelo -cne $script:OcspModelo -or
    (@($c[0].Crls) -join "|") -cne (Get-UrlPublicada (Get-NomesPublicados $Ca).Crl)) { "configuracao do responder alterada por terceiro" }
}
function Test-ConfigVinculada($Est, $Ca, [byte[]]$CaDer) {
  # A configuracao e nossa E o certificado dela e o do diario: sem vinculo nao se presume
  # autoria. So depois de excluida a chave o responder pode ficar sem certificado.
  Test-ConfigNossa $Ca $CaDer; $der = @(Get-ConfigsOcsp)[0].Cert
  if ($der) { if ((Get-Sha256Hex $der) -cne "$($Est.ocsp.sha256)") { "certificado do responder nao e o vinculado no diario" } }
  elseif ($null -ne $Est.ocsp -and $Est.ocsp.excluida -ne $true) { "responder sem o certificado vinculado no diario" }
}
function Test-DelegadoAgora($Est, $Ca, [byte[]]$CaDer) {
  # Antes de cada avanco: configuracao, certificado e custodia da chave, relidos agora.
  Test-ConfigVinculada $Est $Ca $CaDer; $c = @(Get-ConfigsOcsp)[0]; $k = Get-ChaveLida $Est.ocsp.thumb
  if ($c.Erro -ne 0) { "responder com erro $($c.Erro)" }; if ($c.Cert) { Test-CertOcsp $c.Cert $CaDer }
  if ($null -eq $k) { $script:SemChave } else { Test-ChaveVinculada $Est.ocsp $k; Test-ChaveOcsp $k }
}
$script:SemChave = "chave do delegado nao medida"
function Test-ProvaAgora([string]$CaSha) { Test-Prova $script:OcspProva "$((Get-Content -Raw -LiteralPath $script:ArqF9g | ConvertFrom-Json).leaf.serial)" $CaSha }
function Test-F9g($F) {
  # v3.2 aplicado (CDP/AIA http, delta 0) e a folha dele revogada no banco da CA.
  if (-not (Test-Path -LiteralPath $script:ArqF9g)) { return "F-9g: estado.json ausente" }
  $e = Get-Content -Raw -LiteralPath $script:ArqF9g | ConvertFrom-Json; $ca = $F.Ca.PSObject.Copy(); $ca.Aia = @(@($ca.Aia) -cne $script:EntradaOcsp); $l = Get-LinhaCa $ca.Config $e.leaf.requestId
  @(Test-RegrasAcl (Get-AclLocal (Split-Path -Parent $script:ArqF9g)) "pasta"
    Test-RegrasAcl (Get-AclLocal $script:ArqF9g) "estado.json" $false
    Test-EstadoAplicado $e $ca
    if ("$($e.versao)" -cne $script:VersaoF9g -or (Format-Sha $e.ca_sha256) -ne (Format-Sha $F.CaSha256)) { "estado de outra versao ou CA" }
    if ((Get-AcaoRevogar $l) -cne "ja-revogado" -or (Format-Serial "$($l.Serial)") -ne "$($e.leaf.serial)") { "folha sem revogacao no banco da CA" }) | ForEach-Object { "F-9g: $_" }
}
function Assert-SemDivergencia($Div) {
  $d = @($Div | Where-Object { $_ }); foreach ($x in $d) { Say "RECUSADO   PRE            $x" }
  if ($d.Count -gt 0) { throw (Get-Recusa "$($d.Count) divergencia(s) antes de escrever") }
}
function Assert-Janela { if (-not $script:OcspJanela) { Write-Linha NAO_MEDIDO "JANELA" "sem -JanelaConfirmada: emissao concorrente e CRL base nao confirmadas" }; $script:OcspJanela }
function Get-Contexto([string]$Acao) {
  $f = Assert-AlvoDoLab $script:OcspPin; $est = $f.Estado; $nomes = Get-NomesPublicados $f.Ca
  if ("$($est.fase)" -cne $script:Passos[$Acao][0]) { throw (Get-Recusa "fase '$($est.fase)', esperada '$($script:Passos[$Acao][0])': passo fora de ordem ou parcial (usar o desfazer)") }
  Assert-SemDivergencia @(Test-RegrasAcl (Get-AclLocal $PSScriptRoot) "pasta de trabalho"
    Test-F9g $f; Test-DestinosAgora; Test-Recursos $est $f.Ca; Get-ResponderPronto; Test-Modelo (Get-ModeloOcsp); Test-CrlVigente (Get-CrlAtual $f.Ca.Config) $f.CaDer)
  if (@("Aia", "EmitirTeste", "Revogar") -ccontains $Acao) {
    Assert-SemDivergencia @(Test-DelegadoAgora $est $f.Ca $f.CaDer; if ($Acao -ceq "Aia") { Test-ProvaAgora $f.CaSha256 })
  }
  [void](Test-Http "HTTP-CRT" (Get-UrlPublicada $nomes.Crt) $nomes.Crt $f.CaDer); [void](Test-Http "HTTP-CRL" (Get-UrlPublicada $nomes.Crl) $nomes.Crl (Get-CrlAtual $f.Ca.Config))
  if ($script:Falhas -gt 0) { throw (Get-Recusa "CRT ou CRL por HTTP diferente da CA") }
  New-Object PSObject -Property @{ F = $f; Est = $est; Ca = $f.Ca; CaDer = $f.CaDer; Nomes = $nomes }
}
function Set-Recurso($Est, [string]$Nome, [string]$Campo, [scriptblock]$Mutar) {
  # Diario ANTES da mutacao, releitura depois. Campo: gravado (aplica) ou original (desfaz).
  $sit = $(if ($Campo -ceq "gravado") { @("intencao", "gravado") } else { @("restaurando", "restaurado") })
  $v = @($Est.valores | Where-Object { $_.nome -ceq $Nome })[0]; $v.situacao = $sit[0]; Save-Fase $Est
  $rc = & $Mutar $v
  if ($rc -ne 0 -or -not (Test-ListaIgual (Get-Recurso (Get-CaInfo) $Nome) @($v.$Campo))) { Write-Linha FAIL $Nome "rc=$rc ou relido diferente do pretendido: parado, sem repetir"; return $false }
  $v.situacao = $sit[1]; Save-Fase $Est; Write-Linha PASS $Nome "$($sit[1]) e relido"; $true
}
# --- passos: $true so quando tudo foi relido conforme ---
function Invoke-OcspPublicar($C) { Set-Recurso $C.Est "CATemplates" "gravado" { (Invoke-Nativo "certutil" @("-SetCATemplates", "+$($script:OcspModelo)")).Rc } }
function Invoke-OcspConfigurar($C) {
  if (-not (Set-Recurso $C.Est "ConfigOcsp" "gravado" { New-ConfigOcsp $C.Ca $C.CaDer (Get-UrlPublicada $C.Nomes.Crl); 0 })) { return $false }
  if (-not (Assert-DestinosAgora "OCSPSVC" "reiniciar o OCSPSvc")) { return $false }
  Restart-OcspSvc
  for ($i = 0; $i -lt 24; $i++) { $cfg = @(Get-ConfigsOcsp)[0]; if ($cfg.Erro -eq 0 -and $cfg.Cert) { break }; Start-Sleep -Seconds 10 }
  if ($cfg.Erro -ne 0 -or -not $cfg.Cert) { Write-Linha FAIL "DELEGADO" "sem certificado em 240 s (erro $($cfg.Erro))"; return $false }
  # So entra no diario o delegado que esta CA emitiu DEPOIS do Publicar: o que ja existia nao e nosso.
  $x = New-X509 $cfg.Cert; $sha = Get-Sha256Hex $cfg.Cert
  if (@(Get-DelegadosVivos $C.Ca.Config) -cnotcontains $sha -or @($C.Est.delegados) -ccontains $sha) { Write-Linha FAIL "DELEGADO" "certificado do responder nao foi emitido por esta CA neste ciclo: sem vinculo no diario"; return $false }
  $C.Est.ocsp = New-Object PSObject -Property @{ serial = (Format-Serial $x.SerialNumber); thumb = $x.Thumbprint; sha256 = $sha; publica = (Get-PubDoCert $x); chave = $null; excluida = $false; apagada = $false }; Save-Fase $C.Est
  Set-VinculoChave $C.Est (Get-ChaveLida $x.Thumbprint)
  $d = @(Test-DelegadoAgora $C.Est $C.Ca $C.CaDer)
  foreach ($e in $d) { if ($e -ceq $script:SemChave) { Write-Linha NAO_MEDIDO "CHAVE" "chave do delegado nao localizada no servico OCSPSvc" } else { Write-Linha FAIL "DELEGADO" $e } }
  if ($d.Count -gt 0) { return $false }
  Write-Linha PASS "DELEGADO" "serial $($C.Est.ocsp.serial), so OCSPSigning, emitido pela CA, chave vinculada, nao exportavel, restrita ao servico e legivel por ele"; $true
}
function Invoke-OcspAia($C) {
  if (-not (Set-Recurso $C.Est "CACertPublicationURLs" "gravado" { param($v)
        # Custodia e frescor de novo, colados na escrita: o contexto os leu antes das conferencias por HTTP.
        $d = @(@(Test-DelegadoAgora $C.Est $C.Ca $C.CaDer; Test-ProvaAgora $C.F.CaSha256) | Where-Object { $_ }); foreach ($x in $d) { Write-Linha FAIL "REVALIDA" "${x}: AIA nao gravado" }
        if ($d.Count -gt 0) { 1 } else { (Set-ValorCa $v @($v.gravado)).Rc } })) { return $false }
  (Assert-DestinosAgora "CERTSVC" "reiniciar o CertSvc") -and (Restart-Ca $C.Est)
}
function Invoke-OcspEmitirTeste($C) {
  $req = Join-Path $script:Pasta "leaf-revogar.req"; $cer = Join-Path $script:Pasta "leaf-revogar.cer"; $csr = New-PedidoEfemero $script:LeafCn
  $reg = New-Object PSObject -Property @{ cn = $script:LeafCn; arquivo = $cer; spki = (Get-CsrSpki $csr); serial = ""; sha256 = ""; requestId = ""; emissor_sha256 = (Get-Sha256Hex $C.CaDer) }
  [IO.File]::WriteAllText($req, (ConvertTo-Pem $csr "NEW CERTIFICATE REQUEST")); $C.Est.leaf = $reg; Save-Fase $C.Est
  $r = Invoke-Nativo "certreq" @("-q", "-submit", "-config", $C.Ca.Config, "-attrib", "CertificateTemplate:$($script:TemplateLeaf)", $req, $cer)
  foreach ($l in $r.Saida) { if ($l -match "RequestId:\s*`"?(\d+)") { $reg.requestId = $Matches[1]; break } }
  if ($r.Rc -ne 0 -or -not (Test-Path -LiteralPath $cer)) { Write-Linha FAIL "LEAF" "certreq rc=$($r.Rc) RequestId=$($reg.requestId)"; return $false }
  $der = (Read-DerArquivo ([IO.File]::ReadAllBytes($cer)) "CERTIFICATE").Der; $reg.serial = (Get-CertNomes $der).Serial; $reg.sha256 = Get-Sha256Hex $der; Save-Fase $C.Est
  $u = Get-LeafUrls $der; $d = @(Test-LeafVinculado $reg $der $C.CaDer (Get-LinhaCa $C.Ca.Config $reg.requestId))
  if ((@($u.Ocsp) -join "|") -cne $script:OcspUri) { $d += "AIA da folha sem a URI OCSP exata e unica" }
  $u.Ocsp = @(); $d += @(Test-LeafUrls $u $C.Nomes)
  foreach ($x in $d) { Write-Linha FAIL "LEAF" $x }
  if ($d.Count -gt 0) { return $false }
  Write-Linha PASS "LEAF-URLS" "serial $($reg.serial): id-ad-ocsp unico, caIssuers e CDP mantidos"; Say (ConvertTo-Pem $der "CERTIFICATE"); $true
}
function Invoke-OcspRevogar($C) {
  $reg = $C.Est.leaf; $l = Get-LeafAgora $reg $C.Ca $C.CaDer; $d = @($l.Div)
  if ((Get-AcaoRevogar $l.Linha) -cne "revogar") { $d += "folha nao esta emitida no banco da CA" }
  foreach ($x in $d) { Write-Linha FAIL "REVOGA" $x }
  $d.Count -eq 0 -and (Revoke-Serial $C.Ca $reg.serial 1) -and (Publish-CrlConferida $C.Est $C.Ca $C.CaDer @($reg.serial))
}
function Revoke-Serial($Ca, [string]$Serial, [int]$Motivo) {
  $r = Invoke-Nativo "certutil" @("-config", $Ca.Config, "-revoke", $Serial, "$Motivo"); $e = $(if ($r.Rc -eq 0) { "PASS" } else { "FAIL" })
  Write-Linha $e "REVOGA" "serial $Serial certutil -revoke rc=$($r.Rc)"; $r.Rc -eq 0
}
function Publish-CrlConferida($Est, $Ca, [byte[]]$CaDer, [string[]]$Seriais) {
  # Publica, confere a CRL servida por HTTP e cada serial revogado nela.
  if (-not (Publish-Crl $Est $Ca)) { return $false }
  $crl = Get-CrlAtual $Ca.Config; $nome = (Get-NomesPublicados $Ca).Crl
  foreach ($x in @(Test-CrlVigente $crl $CaDer)) { Write-Linha FAIL "CRL-DEPOIS" $x }
  [void](Test-Http "HTTP-CRL" (Get-UrlPublicada $nome) $nome $crl)
  foreach ($s in $Seriais) { Test-CrlSerial "CRL-DEPOIS" $crl $CaDer $s "revoked" }
  $script:Falhas -eq 0
}
function Invoke-OcspEstado {
  $f = Get-FatosDoLab $script:OcspPin; Say "# fase='$($f.Estado.fase)' leaf=$($f.Estado.leaf.serial) delegado=$($f.Estado.ocsp.serial)"
  foreach ($x in @(Test-FatosDoLab $f; Test-F9g $f; Test-Recursos $f.Estado $f.Ca; Get-ResponderPronto; Test-Modelo (Get-ModeloOcsp)) | Where-Object { $_ }) { Say "# informativo: $x" }
}
function Invoke-OcspPasso([string]$Acao) {
  if ($Acao -ceq "Estado") { Invoke-OcspEstado; return }
  if ($Acao -ceq "Aia" -and -not $script:OcspProva) { Write-Linha NAO_MEDIDO "PROVA" "sem -ProvaLinApp01: rode sonda-ocsp-direta.sh na lin-app01"; return }
  if (-not (Assert-Janela)) { return }
  $c = Get-Contexto $Acao
  if ($Acao -ceq "Publicar") {
    $antes = [string[]]@(Get-DelegadosVivos $c.Ca.Config); New-PastaProtegida $script:Pasta; $script:Mutou = $true
    $vals = foreach ($n in @("CATemplates", "ConfigOcsp", "CACertPublicationURLs")) { $o = Get-Recurso $c.Ca $n; New-Object PSObject -Property @{ nome = $n; tipo = "multi"; original = $o; gravado = (Get-AlvoOcsp $n $o); situacao = "original" } }
    $c.Est = New-Object PSObject -Property @{ versao = $script:Versao; host = $c.F.Computador; ca = $c.F.CaConfig; ca_sha256 = $c.F.CaSha256; criado_utc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"); fase = ""; valores = @($vals); delegados = $antes; ocsp = $null; leaf = $null }
  }
  Save-Fase $c.Est $script:Passos[$Acao][1]
  if (-not (& "Invoke-Ocsp$Acao" $c)) { return }
  foreach ($x in @(Test-Recursos $c.Est (Get-CaInfo))) { Write-Linha FAIL "RELIDO" $x }
  if ($script:Falhas -gt 0) { return }
  Save-Fase $c.Est $script:Passos[$Acao][2]; Write-Linha PASS "FASE" $c.Est.fase
}
function Invoke-Principal([string]$Nome, [scriptblock]$Corpo) {
  # Uma execucao por vez: arquivo exclusivo, que some com o processo. Devolve o rc.
  $script:Falhas = 0; $script:NaoMedido = 0; $script:Mutou = $false; $recusado = $false; $t = $null
  try {
    try { $t = New-Object IO.FileStream($script:OcspTrava, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose) } catch { throw (Get-Recusa "trava: outra execucao em curso") }
    [void](& $Corpo)
  } catch {
    if ($_.Exception.Message -like "RECUSADO:*") { Say $_.Exception.Message; $recusado = $true } else { Write-Linha FAIL "EXCECAO" "$(Format-Excecao $_) (linha $($_.InvocationInfo.ScriptLineNumber))" }
  } finally { if ($t) { $t.Dispose() } }
  Say "# fim $Nome falhas=$($script:Falhas) nao_medido=$($script:NaoMedido) recusado=$recusado"
  if ($recusado -and -not $script:Mutou) { 2 } elseif ($recusado -or $script:Falhas -gt 0) { 1 } elseif ($script:NaoMedido -gt 0) { 3 } else { 0 }
}
function Assert-Host {
  $id = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or (Get-Service -Name CertSvc -ErrorAction SilentlyContinue).Status -ne "Running") { Say "uso: administrador, com o CertSvc em execucao"; exit 2 }
}
if ($script:OcspSo) { return }
Assert-Host
exit (Invoke-Principal "adcs-ocsp-v1 $($script:OcspAcao)" { Invoke-OcspPasso $script:OcspAcao })
