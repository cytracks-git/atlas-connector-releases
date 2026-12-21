# adcs-empresa-v1.ps1 - Missao 100, F-9b (t_2237a278). ESCREVE NA CA DO LAB.
#
# Deixa a CA "Delinea Lab Issuing CA" (Enterprise Root, DC01) como uma CA de
# empresa: CDP e AIA publicados por HTTP, URL de OCSP no AIA e o Online
# Responder com uma configuracao de revogacao para a CA. Escrita autorizada
# pelo H1 SO no lab descartavel (Skytap, delinea.lab). Nao rodar fora dele.
#
# Acoes (-Acao):
#   Estado       so le: mostra o que este script ja mudou (estado.json) e as
#                URLs atuais da CA. Nao altera nada.
#   Publicar     idempotente. 1) guarda o estado original (estado.json e
#                reg export); 2) emite o leaf ANTES (CA sem URL); 3) grava
#                CRLPublicationURLs e CACertPublicationURLs com certutil -setreg;
#                4) publica o template OCSPResponseSigning e da Enroll ao
#                computador do DC; 5) reinicia CertSvc e roda certutil -crl;
#                6) publica o .crt da CA e o diretorio virtual CertEnroll no
#                IIS; 7) emite o leaf DEPOIS e compara as extensoes dos dois
#                (ANTES e DEPOIS ficam tambem em /CertEnroll/m100-f9b/ para a
#                sonda do lin-app01); 8) configura o Online Responder e a
#                configuracao de revogacao.
#   EmitirTeste  emite um leaf novo para o teste de revogacao e publica leaf e
#                CA (PEM, publicos) em http://<host>/CertEnroll/m100-f9b/.
#   Revogar      revoga o ultimo leaf de teste (motivo 1, keyCompromise),
#                publica a CRL e espera o OCSP enxergar a revogacao.
#
# Rollback: adcs-empresa-desfazer-v1.ps1 (le o mesmo estado.json).
# Saida: linhas "PASS|FAIL|NAO_MEDIDO ITEM detalhe". rc: 0 = so PASS;
# 1 = algum FAIL; 2 = uso/pre-condicao; 3 = sem FAIL, com NAO_MEDIDO.
# Nenhum segredo entra nem sai: so certificados publicos, CRL e URLs. A chave
# privada de cada leaf de teste nasce nao exportavel e e apagada ao fim.
#
# Uso, no DC01, PowerShell como administrador do dominio:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v1.ps1 -Acao Publicar
param(
  [ValidateSet("Estado", "Publicar", "EmitirTeste", "Revogar")]
  [string]$Acao = "Estado",
  [string]$HostPki = "dc01.delinea.lab",
  [string]$DominioLeaf = "delinea.lab",
  [string]$TemplateLeaf = "WebServer",
  [int]$EsperaOcspSegundos = 240
)

$ErrorActionPreference = "Stop"
$script:Falhas = 0
$script:NaoMedido = 0
$script:Pasta = Join-Path $env:ProgramData "atlas-m100-f9b"
$script:ArqEstado = Join-Path $script:Pasta "estado.json"
$script:CertEnroll = Join-Path $env:SystemRoot "System32\CertSrv\CertEnroll"
$script:AppCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"
$script:Site = "Default Web Site"
# Online Responder: flags de assinatura (IOCSPCAConfiguration::SigningFlags,
# learn.microsoft.com, certadm.h): SILENT 0x1 | AUTORENEWAL 0x4 |
# FORCE_ISSUER_ISCA 0x8 | AUTODISCOVER 0x10 | RESPONDER_ID_KEYHASH 0x40 |
# AUTOENROLLMENT 0x200. Certificado de assinatura delegado, do template
# OCSPResponseSigning, emitido pela propria CA.
$script:OcspSigningFlags = 0x25D
# RefreshTimeOut do provedor e em MILISSEGUNDOS (PKISolutions/pkix.net,
# OcspResponderRevocationConfiguration.cs: minutos * 60000). 1 minuto no lab,
# para a revogacao aparecer no OCSP sem esperar o nextUpdate da CRL.
$script:OcspRefreshMs = 60000
$script:OcspProvider = "{4956d17f-88fd-4198-b287-1e6e65883b19}"

# ---------------------------------------------------------------------------
# Funcoes puras (sem efeito no host). O teste offline as carrega com
# dot-source: testar-adcs-empresa-v1.ps1.
# ---------------------------------------------------------------------------

function Get-LocalDaEntrada([string]$Entrada) {
  # "65:C:\x\%3.crl" -> "c:\x\%3.crl"; a chave de comparacao e o local, sem as flags.
  $i = $Entrada.IndexOf(":")
  if ($i -lt 1) { throw "entrada de publicacao sem flags: '$Entrada'" }
  $Entrada.Substring($i + 1).Trim().ToLowerInvariant()
}

function Merge-PublicacaoUrls([string[]]$Atuais, [string[]]$Desejadas) {
  # Mantem a ordem e as entradas que nao sao nossas; troca a entrada de mesmo
  # local pela desejada (flags novas); acrescenta as que faltam. Aplicar duas
  # vezes da o mesmo resultado (idempotente), e sem diferenca nao ha escrita.
  $porLocal = @{}
  foreach ($d in $Desejadas) { $porLocal[(Get-LocalDaEntrada $d)] = $d }
  $saida = New-Object System.Collections.Generic.List[string]
  foreach ($a in @($Atuais)) {
    if ([string]::IsNullOrWhiteSpace($a)) { continue }
    $loc = Get-LocalDaEntrada $a
    $item = $a
    if ($porLocal.ContainsKey($loc)) { $item = $porLocal[$loc] }
    if (-not $saida.Contains($item)) { $saida.Add($item) }
  }
  foreach ($d in $Desejadas) { if (-not $saida.Contains($d)) { $saida.Add($d) } }
  , $saida.ToArray()
}

function Join-ParaCertutil([string[]]$Entradas) {
  # certutil -setreg separa REG_MULTI_SZ pelo texto literal \n. Uma entrada que
  # ja contenha \n ou aspas seria partida ou cortada em silencio: recusa.
  foreach ($e in $Entradas) {
    if ($e.Contains('\n') -or $e.Contains('"')) { throw "entrada nao representavel no certutil -setreg: '$e'" }
  }
  [string]::Join('\n', $Entradas)
}

function Test-ListaIgual([string[]]$A, [string[]]$B) {
  $a1 = @($A); $b1 = @($B)
  if ($a1.Count -ne $b1.Count) { return $false }
  for ($i = 0; $i -lt $a1.Count; $i++) { if ($a1[$i] -cne $b1[$i]) { return $false } }
  $true
}

function Read-DerTlv([byte[]]$B, [int]$Pos) {
  if ($Pos + 2 -gt $B.Length) { throw "DER: TLV truncado em $Pos" }
  $tag = [int]$B[$Pos]
  $p = $Pos + 1
  $len = [int]$B[$p]; $p++
  if (($len -band 0x80) -ne 0) {
    $n = $len -band 0x7F
    if ($n -lt 1 -or $n -gt 4) { throw "DER: comprimento invalido em $Pos" }
    $len = 0
    for ($i = 0; $i -lt $n; $i++) { $len = ($len * 256) + [int]$B[$p]; $p++ }
  }
  if ($p + $len -gt $B.Length) { throw "DER: TLV passa do fim em $Pos" }
  New-Object PSObject -Property @{ Tag = $tag; Ini = $p; Len = $len; Fim = ($p + $len) }
}

function Get-DerFilhos([byte[]]$B, [int]$Ini, [int]$Fim) {
  $r = New-Object System.Collections.ArrayList
  $p = $Ini
  while ($p -lt $Fim) { $t = Read-DerTlv $B $p; [void]$r.Add($t); $p = $t.Fim }
  , $r.ToArray()
}

function Get-DerBytes([byte[]]$B, $Tlv) {
  $o = New-Object byte[] $Tlv.Len
  [Array]::Copy($B, $Tlv.Ini, $o, 0, $Tlv.Len)
  , $o
}

function ConvertTo-HexDer([byte[]]$B) { ([BitConverter]::ToString($B)) -replace "-", "" }

function Find-DerExtensao([byte[]]$B, [string]$OidHex) {
  # Procura, em qualquer nivel, Extension ::= SEQUENCE { OID, [BOOLEAN], OCTET
  # STRING } com o OID pedido e devolve os bytes do extnValue (ou $null).
  $pilha = New-Object System.Collections.Stack
  $pilha.Push(@(0, $B.Length))
  while ($pilha.Count -gt 0) {
    $faixa = $pilha.Pop()
    foreach ($t in (Get-DerFilhos $B $faixa[0] $faixa[1])) {
      if (($t.Tag -band 0x20) -eq 0) { continue }
      $filhos = Get-DerFilhos $B $t.Ini $t.Fim
      if ($t.Tag -eq 0x30 -and $filhos.Count -ge 2 -and $filhos[0].Tag -eq 0x06) {
        if ((ConvertTo-HexDer (Get-DerBytes $B $filhos[0])) -eq $OidHex) {
          $v = $filhos[$filhos.Count - 1]
          if ($v.Tag -ne 0x04) { throw "DER: extensao $OidHex sem OCTET STRING" }
          return , (Get-DerBytes $B $v)
        }
      }
      $pilha.Push(@($t.Ini, $t.Fim))
    }
  }
  $null
}

function Get-DerUris([byte[]]$B) {
  # Todo GeneralName uniformResourceIdentifier ([6] IA5String, tag 0x86).
  $uris = New-Object System.Collections.ArrayList
  $pilha = New-Object System.Collections.Stack
  $pilha.Push(@(0, $B.Length))
  while ($pilha.Count -gt 0) {
    $faixa = $pilha.Pop()
    foreach ($t in (Get-DerFilhos $B $faixa[0] $faixa[1])) {
      if ($t.Tag -eq 0x86) { [void]$uris.Add([Text.Encoding]::ASCII.GetString((Get-DerBytes $B $t))) }
      elseif (($t.Tag -band 0x20) -ne 0) { $pilha.Push(@($t.Ini, $t.Fim)) }
    }
  }
  # Sem virgula: quem chama embrulha em @(), e o pipeline entrega string a
  # string (com a virgula, @() fazia lista de lista e a URI virava
  # "System.Object[]" na saida; medido no teste focal, T6c).
  $uris.ToArray()
}

$script:OidCdp = "551D1F"              # 2.5.29.31 CRL Distribution Points
$script:OidAia = "2B06010505070101"    # 1.3.6.1.5.5.7.1.1 Authority Info Access
$script:OidOcsp = "2B06010505073001"   # 1.3.6.1.5.5.7.48.1 id-ad-ocsp
$script:OidCaIssuers = "2B06010505073002" # 1.3.6.1.5.5.7.48.2 id-ad-caIssuers
$script:OidFreshest = "551D2E"         # 2.5.29.46 Freshest CRL (delta)

function Get-LeafUrls([byte[]]$Der) {
  # Le do PROPRIO certificado (DER) as URIs de CDP, OCSP e caIssuers. Nao usa
  # Format() do Windows: a saida dele muda com o idioma do sistema.
  $r = New-Object PSObject -Property @{ Cdp = @(); Ocsp = @(); CaIssuers = @(); Outros = @() }
  $cdp = Find-DerExtensao $Der $script:OidCdp
  if ($null -ne $cdp) { $r.Cdp = @(Get-DerUris $cdp) }
  $aia = Find-DerExtensao $Der $script:OidAia
  if ($null -ne $aia) {
    $seq = Read-DerTlv $aia 0
    foreach ($ad in (Get-DerFilhos $aia $seq.Ini $seq.Fim)) {
      $f = Get-DerFilhos $aia $ad.Ini $ad.Fim
      if ($f.Count -lt 2 -or $f[0].Tag -ne 0x06) { continue }
      $metodo = ConvertTo-HexDer (Get-DerBytes $aia $f[0])
      $uri = $null
      if ($f[1].Tag -eq 0x86) { $uri = [Text.Encoding]::ASCII.GetString((Get-DerBytes $aia $f[1])) }
      if ($null -eq $uri) { continue }
      if ($metodo -eq $script:OidOcsp) { $r.Ocsp += $uri }
      elseif ($metodo -eq $script:OidCaIssuers) { $r.CaIssuers += $uri }
      else { $r.Outros += $uri }
    }
  }
  $r
}

function Get-CrlSeriais([byte[]]$Der) {
  # Seriais (hex maiusculo, sem zeros a esquerda) em revokedCertificates.
  $cl = Read-DerTlv $Der 0
  $tbs = (Get-DerFilhos $Der $cl.Ini $cl.Fim)[0]
  $passouTempo = $false
  $seriais = New-Object System.Collections.ArrayList
  foreach ($c in (Get-DerFilhos $Der $tbs.Ini $tbs.Fim)) {
    if ($c.Tag -eq 0x17 -or $c.Tag -eq 0x18) { $passouTempo = $true; continue }
    if ($passouTempo -and $c.Tag -eq 0x30) {
      foreach ($rv in (Get-DerFilhos $Der $c.Ini $c.Fim)) {
        $s = (Get-DerFilhos $Der $rv.Ini $rv.Fim)[0]
        if ($s.Tag -ne 0x02) { throw "DER: revokedCertificates sem INTEGER" }
        [void]$seriais.Add((Format-Serial (ConvertTo-HexDer (Get-DerBytes $Der $s))))
      }
      break
    }
  }
  , $seriais.ToArray()
}

function Format-Serial([string]$Hex) {
  $h = ($Hex -replace "[^0-9A-Fa-f]", "").ToUpperInvariant().TrimStart("0")
  if ($h -eq "") { "0" } else { $h }
}

function Test-UrlEmpresa([string]$Url, [string]$HostEsperado) {
  # URL de cliente de empresa: http, host = nome esperado (nunca IP cru), sem
  # espaco cru (o cliente partiria a URL).
  if ($Url -match "\s") { return "tem espaco cru" }
  $u = $null
  if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return "nao e URL absoluta" }
  if ($u.Scheme -ne "http") { return "esquema $($u.Scheme), esperado http" }
  if ($u.Host -ne $HostEsperado.ToLowerInvariant()) { return "host $($u.Host), esperado $HostEsperado" }
  ""
}

function ConvertFrom-CaTemplates([string[]]$Linhas) {
  # "WebServer: Web Server -- Auto-Enroll: ..." -> "WebServer". A linha final
  # "CertUtil: -CATemplates command completed..." nao e template.
  $r = New-Object System.Collections.ArrayList
  foreach ($l in $Linhas) {
    if ($l -match "^CertUtil:") { continue }
    if ($l -match "^([A-Za-z0-9_\-\.]+): ") { [void]$r.Add($Matches[1]) }
  }
  , $r.ToArray()
}

function ConvertTo-Pem([byte[]]$Der) {
  $b = [Convert]::ToBase64String($Der)
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("-----BEGIN CERTIFICATE-----`n")
  for ($i = 0; $i -lt $b.Length; $i += 64) { [void]$sb.Append($b.Substring($i, [Math]::Min(64, $b.Length - $i))).Append("`n") }
  [void]$sb.Append("-----END CERTIFICATE-----`n")
  $sb.ToString()
}

function Get-Sha256Hex([byte[]]$B) {
  ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($B))) -replace "-", ":"
}

# ---------------------------------------------------------------------------
# Saida e estado
# ---------------------------------------------------------------------------

function Say([string]$Texto) {
  # Direto no stdout do processo, fora do pipeline: funcao que imprime e
  # devolve valor nao mistura texto no retorno, e "> arquivo" captura tudo.
  [Console]::Out.WriteLine($Texto)
}

function Write-Linha([string]$Estado, [string]$Item, [string]$Detalhe) {
  Say ("{0,-10} {1,-14} {2}" -f $Estado, $Item, $Detalhe)
  if ($Estado -eq "FAIL") { $script:Falhas++ }
  if ($Estado -eq "NAO_MEDIDO") { $script:NaoMedido++ }
}

function Invoke-Nativo([string]$Exe, [string[]]$Argumentos) {
  # Roda um executavel nativo; devolve saida (linhas) e rc sem abortar.
  $ErrorActionPreference = "Continue"
  $out = & $Exe @Argumentos 2>&1 | ForEach-Object { "$_" }
  New-Object PSObject -Property @{ Rc = $LASTEXITCODE; Saida = @($out) }
}

function Get-Estado {
  if (Test-Path $script:ArqEstado) { return (Get-Content -Raw $script:ArqEstado | ConvertFrom-Json) }
  $null
}

function Save-Estado($Est) {
  $Est | ConvertTo-Json -Depth 6 | Set-Content -Encoding ASCII -Path $script:ArqEstado
}

function Set-Campo($Obj, [string]$Nome, $Valor) {
  $Obj | Add-Member -NotePropertyName $Nome -NotePropertyValue $Valor -Force
}

function Get-CaInfo {
  $base = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
  $ativa = (Get-ItemProperty -Path $base -Name Active).Active
  $chave = Join-Path $base $ativa
  $p = Get-ItemProperty -Path $chave
  New-Object PSObject -Property @{
    Ativa = $ativa; Chave = $chave; Nome = $p.CommonName; Servidor = $p.CAServerName
    Tipo = $p.CAType; Config = ($p.CAServerName + "\" + $p.CommonName)
    Cdp = @($p.CRLPublicationURLs); Aia = @($p.CACertPublicationURLs)
    DeltaUnits = [int]$p.CRLDeltaPeriodUnits
  }
}

function Get-CaCertDer {
  $tmp = Join-Path $script:Pasta ("ca-" + [guid]::NewGuid().ToString("N") + ".cer")
  $r = Invoke-Nativo "certutil" @("-ca.cert", $tmp)
  if ($r.Rc -ne 0 -or -not (Test-Path $tmp)) { throw "certutil -ca.cert falhou (rc=$($r.Rc))" }
  $b = [IO.File]::ReadAllBytes($tmp)
  Remove-Item -Force $tmp
  , $b
}

function Get-CaTemplates {
  $r = Invoke-Nativo "certutil" @("-CATemplates")
  if ($r.Rc -ne 0) { throw "certutil -CATemplates falhou (rc=$($r.Rc))" }
  , (ConvertFrom-CaTemplates $r.Saida)
}

function Get-DesejadasCdp { , @("6:http://$HostPki/CertEnroll/%3%8%9.crl") }
function Get-DesejadasAia {
  , @(("1:" + $script:CertEnroll + "\%3%4.crt"), "2:http://$HostPki/CertEnroll/%3%4.crt", "32:http://$HostPki/ocsp")
}

function Get-Url([string]$Url) {
  # Baixa como cliente: sem proxy e sem cache local.
  $wc = New-Object System.Net.WebClient
  $wc.Proxy = $null
  $wc.CachePolicy = New-Object System.Net.Cache.RequestCachePolicy([System.Net.Cache.RequestCacheLevel]::NoCacheNoStore)
  try { , $wc.DownloadData($Url) } finally { $wc.Dispose() }
}

# ---------------------------------------------------------------------------
# Passos com efeito
# ---------------------------------------------------------------------------

function New-LeafTeste([string]$Nome, $Ca, $Est) {
  $tpl = Get-CaTemplates
  if ($tpl -notcontains $TemplateLeaf) {
    $r = Invoke-Nativo "certutil" @("-SetCATemplates", ("+" + $TemplateLeaf))
    if ($r.Rc -ne 0) { throw "certutil -SetCATemplates +$TemplateLeaf falhou (rc=$($r.Rc))" }
    Set-Campo $Est "templatesAdicionados" (@($Est.templatesAdicionados) + $TemplateLeaf | Where-Object { $_ })
    Save-Estado $Est
    Start-Sleep -Seconds 5
  }
  $cn = "m100-f9b-$Nome.$DominioLeaf"
  $inf = Join-Path $script:Pasta "leaf-$Nome.inf"
  $req = Join-Path $script:Pasta "leaf-$Nome.req"
  $cer = Join-Path $script:Pasta "leaf-$Nome.cer"
  foreach ($f in @($req, $cer, (Join-Path $script:Pasta "leaf-$Nome.rsp"))) { if (Test-Path $f) { Remove-Item -Force $f } }
  # Here-string em aspas simples: "$Windows NT$" e literal do certreq.
  $modelo = @'
[Version]
Signature="$Windows NT$"
[NewRequest]
Subject = "CN=__CN__"
KeyAlgorithm = RSA
KeyLength = 2048
HashAlgorithm = SHA256
Exportable = FALSE
MachineKeySet = FALSE
ProviderName = "Microsoft Software Key Storage Provider"
RequestType = PKCS10
KeyUsage = 0xa0
[Extensions]
2.5.29.17 = "{text}"
_continue_ = "dns=__CN__"
'@
  Set-Content -Encoding ASCII -Path $inf -Value ($modelo -replace "__CN__", $cn)
  $r = Invoke-Nativo "certreq" @("-q", "-new", $inf, $req)
  if ($r.Rc -ne 0) { throw "certreq -new falhou (rc=$($r.Rc)): $($r.Saida -join ' ')" }
  $r = Invoke-Nativo "certreq" @("-q", "-submit", "-config", $Ca.Config, "-attrib", "CertificateTemplate:$TemplateLeaf", $req, $cer)
  $rid = ($r.Saida | Where-Object { $_ -match "RequestId:\s*""?(\d+)" } | Select-Object -First 1)
  if ($rid -match "(\d+)") { $rid = $Matches[1] } else { $rid = "?" }
  # A chave do pedido fica no repositorio REQUEST do usuario: apaga (o leaf de
  # teste so precisa da parte publica).
  Get-ChildItem Cert:\CurrentUser\REQUEST -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq "CN=$cn" } | ForEach-Object { Remove-Item -Path $_.PSPath -DeleteKey -ErrorAction SilentlyContinue }
  if ($r.Rc -ne 0 -or -not (Test-Path $cer)) { throw "certreq -submit falhou (rc=$($r.Rc), RequestId=$rid): $($r.Saida -join ' ')" }
  $der = [IO.File]::ReadAllBytes($cer)
  $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $der)
  $info = New-Object PSObject -Property @{ nome = $Nome; cn = $cn; serial = (Format-Serial $x.SerialNumber); requestId = $rid; arquivo = $cer; emitido_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
  Set-Campo $Est "leafs" (@($Est.leafs) + $info | Where-Object { $_ })
  Save-Estado $Est
  Say ("# leaf $Nome emitido: CN=$cn serial=" + $info.serial + " RequestId=$rid")
  , $der
}

function Show-LeafUrls([string]$Nome, [byte[]]$Der) {
  $u = Get-LeafUrls $Der
  Say ("# leaf $Nome CDP=[" + ($u.Cdp -join ", ") + "] OCSP=[" + ($u.Ocsp -join ", ") + "] caIssuers=[" + ($u.CaIssuers -join ", ") + "]")
  $u
}

function Test-LeafDeEmpresa([string]$Nome, [byte[]]$Der, [byte[]]$CaDer) {
  $u = Show-LeafUrls $Nome $Der
  $cdpHttp = @($u.Cdp | Where-Object { $_ -like "http*" })
  if ($cdpHttp.Count -eq 0) { Write-Linha FAIL "CDP-$Nome" "leaf sem URL http no CRL Distribution Points" }
  foreach ($c in $cdpHttp) {
    $m = Test-UrlEmpresa $c $HostPki
    if ($m) { Write-Linha FAIL "CDP-$Nome" "$c : $m"; continue }
    try {
      $b = Get-Url $c
      $arq = Join-Path $script:CertEnroll ([Uri]::UnescapeDataString(([Uri]$c).Segments[-1]))
      $local = [IO.File]::ReadAllBytes($arq)
      if ((Get-Sha256Hex $b) -eq (Get-Sha256Hex $local)) {
        Write-Linha PASS "CDP-$Nome" "$c : HTTP 200, $($b.Length) bytes, igual a $arq"
      } else { Write-Linha FAIL "CDP-$Nome" "$c : baixou $($b.Length) bytes diferentes de $arq" }
    } catch { Write-Linha FAIL "CDP-$Nome" "$c : $($_.Exception.Message)" }
  }
  if (@($u.CaIssuers).Count -eq 0) { Write-Linha FAIL "AIA-$Nome" "leaf sem caIssuers no AIA" }
  foreach ($c in @($u.CaIssuers | Where-Object { $_ -like "http*" })) {
    $m = Test-UrlEmpresa $c $HostPki
    if ($m) { Write-Linha FAIL "AIA-$Nome" "$c : $m"; continue }
    try {
      $b = Get-Url $c
      if ((Get-Sha256Hex $b) -eq (Get-Sha256Hex $CaDer)) {
        Write-Linha PASS "AIA-$Nome" "$c : HTTP 200, igual ao certificado da CA (sha256 $(Get-Sha256Hex $CaDer))"
      } else { Write-Linha FAIL "AIA-$Nome" "$c : conteudo difere do certificado da CA" }
    } catch { Write-Linha FAIL "AIA-$Nome" "$c : $($_.Exception.Message)" }
  }
  $esperada = "http://$HostPki/ocsp"
  if (@($u.Ocsp) -contains $esperada) { Write-Linha PASS "OCSPURL-$Nome" "AIA traz OCSP $esperada" }
  else { Write-Linha FAIL "OCSPURL-$Nome" ("AIA sem OCSP $esperada; OCSP=[" + ($u.Ocsp -join ", ") + "]") }
}

function Test-LeafSemUrl([string]$Nome, [byte[]]$Der) {
  # Controle negativo: o leaf ANTES nao pode ter URL de cliente.
  $u = Show-LeafUrls $Nome $Der
  $http = @($u.Cdp + $u.CaIssuers + $u.Ocsp | Where-Object { $_ -like "http*" })
  if ($http.Count -eq 0) { Write-Linha PASS "NEG-$Nome" "leaf ANTES sem URL http em CDP/AIA/OCSP (o que o achado mediu)" }
  else { Write-Linha FAIL "NEG-$Nome" ("leaf ANTES ja tinha URL http: " + ($http -join ", ") + " (controle negativo invalido)") }
}

function Set-Publicacao($Ca, $Est) {
  $mudou = $false
  foreach ($par in @(@("CRLPublicationURLs", $Ca.Cdp, (Get-DesejadasCdp)), @("CACertPublicationURLs", $Ca.Aia, (Get-DesejadasAia)))) {
    $nome = $par[0]; $atual = @($par[1]); $novo = Merge-PublicacaoUrls $atual $par[2]
    if (Test-ListaIgual $atual $novo) { Write-Linha PASS "REG-$nome" "ja configurado, sem escrita"; continue }
    $r = Invoke-Nativo "certutil" @("-setreg", "CA\$nome", (Join-ParaCertutil $novo))
    $lido = @((Get-ItemProperty -Path $Ca.Chave -Name $nome).$nome)
    if ($r.Rc -eq 0 -and (Test-ListaIgual $lido $novo)) {
      Write-Linha PASS "REG-$nome" ("gravado e relido: " + ($lido -join " | "))
      $mudou = $true
    } else { Write-Linha FAIL "REG-$nome" ("rc=$($r.Rc); relido: " + ($lido -join " | ")) }
  }
  $mudou
}

function Set-TemplateOcsp($Est) {
  $tpl = Get-CaTemplates
  if ($tpl -notcontains "OCSPResponseSigning") {
    $r = Invoke-Nativo "certutil" @("-SetCATemplates", "+OCSPResponseSigning")
    if ($r.Rc -ne 0) { Write-Linha FAIL "TPL-OCSP" "certutil -SetCATemplates +OCSPResponseSigning rc=$($r.Rc)"; return }
    Set-Campo $Est "templatesAdicionados" (@($Est.templatesAdicionados) + "OCSPResponseSigning" | Where-Object { $_ })
    Save-Estado $Est
    Write-Linha PASS "TPL-OCSP" "OCSPResponseSigning publicado na CA"
  } else { Write-Linha PASS "TPL-OCSP" "OCSPResponseSigning ja publicado na CA" }
  # O Online Responder (conta do computador) pede o proprio certificado de
  # assinatura: precisa de Enroll no template.
  $cfgNc = ([ADSI]"LDAP://RootDSE").configurationNamingContext
  $dn = "CN=OCSPResponseSigning,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfgNc"
  $quem = "$env:USERDOMAIN\$env:COMPUTERNAME`$"
  $r = Invoke-Nativo "dsacls" @($dn)
  $tem = @($r.Saida | Where-Object { $_ -match ("Allow\s+" + [regex]::Escape($quem) + "\s") -and $_ -match "Enroll" })
  if ($tem.Count -gt 0) { Write-Linha PASS "ACL-OCSP" "$quem ja tem Enroll em OCSPResponseSigning"; return }
  $tinhaAlgo = @($r.Saida | Where-Object { $_ -match ("Allow\s+" + [regex]::Escape($quem) + "\s") }).Count -gt 0
  $r = Invoke-Nativo "dsacls" @($dn, "/G", "${quem}:CA;Enroll", "${quem}:CA;AutoEnrollment")
  if ($r.Rc -ne 0) { Write-Linha FAIL "ACL-OCSP" "dsacls /G rc=$($r.Rc): $($r.Saida | Select-Object -Last 2)"; return }
  Set-Campo $Est "aclAdicionada" (New-Object PSObject -Property @{ dn = $dn; quem = $quem; tinhaOutraAce = $tinhaAlgo })
  Save-Estado $Est
  Write-Linha PASS "ACL-OCSP" "Enroll e AutoEnrollment dados a $quem em $dn"
}

function Restart-Ca {
  Restart-Service -Name CertSvc -Force
  $ok = $false
  for ($i = 0; $i -lt 30; $i++) {
    $r = Invoke-Nativo "certutil" @("-ping")
    if ($r.Rc -eq 0) { $ok = $true; break }
    Start-Sleep -Seconds 2
  }
  if (-not $ok) { Write-Linha FAIL "CERTSVC" "certutil -ping nao respondeu em 60 s depois do restart"; return }
  Write-Linha PASS "CERTSVC" "reiniciado, certutil -ping rc=0"
  $r = Invoke-Nativo "certutil" @("-crl")
  if ($r.Rc -eq 0) { Write-Linha PASS "CRL-PUBLICADA" "certutil -crl rc=0" } else { Write-Linha FAIL "CRL-PUBLICADA" "certutil -crl rc=$($r.Rc)" }
}

function Set-ArquivoAia($Ca, [byte[]]$CaDer, $Est) {
  # %3%4.crt; %4 (sufixo de renovacao) e vazio enquanto a CA tiver um so
  # certificado. A conferencia de verdade e o AIA-depois: baixa a URL do leaf
  # e compara com o certificado da CA.
  $arq = Join-Path $script:CertEnroll ($Ca.Ativa + ".crt")
  if ((Test-Path $arq) -and ((Get-Sha256Hex ([IO.File]::ReadAllBytes($arq))) -eq (Get-Sha256Hex $CaDer))) {
    Write-Linha PASS "AIA-ARQUIVO" "$arq ja existe e e o certificado da CA"; return
  }
  if (-not (Test-Path $arq)) { Set-Campo $Est "aiaArquivoCriado" $arq; Save-Estado $Est }
  [IO.File]::WriteAllBytes($arq, $CaDer)
  Write-Linha PASS "AIA-ARQUIVO" "$arq gravado (DER, sha256 $(Get-Sha256Hex $CaDer))"
}

function Set-IisCertEnroll($Est) {
  if (-not (Test-Path $script:AppCmd)) { Write-Linha FAIL "IIS" "appcmd ausente: IIS nao instalado"; return }
  $vd = "$($script:Site)/CertEnroll"
  $r = Invoke-Nativo $script:AppCmd @("list", "vdir", $vd)
  if (@($r.Saida | Where-Object { $_ -match "^VDIR" }).Count -eq 0) {
    $r = Invoke-Nativo $script:AppCmd @("add", "vdir", "/app.name:$($script:Site)/", "/path:/CertEnroll", "/physicalPath:$($script:CertEnroll)")
    if ($r.Rc -ne 0) { Write-Linha FAIL "IIS-VDIR" "appcmd add vdir rc=$($r.Rc): $($r.Saida -join ' ')"; return }
    Set-Campo $Est "vdirCriado" $vd; Save-Estado $Est
    Write-Linha PASS "IIS-VDIR" "$vd -> $($script:CertEnroll) criado"
  } else { Write-Linha PASS "IIS-VDIR" ("ja existe: " + ($r.Saida -join " ")) }
  # So leitura: a regra de entrada da porta 80 que o IIS instala.
  $fw = Get-NetFirewallRule -Name "IIS-WebServerRole-HTTP-In-TCP" -ErrorAction SilentlyContinue
  if ($fw -and "$($fw.Enabled)" -eq "True") { Write-Linha PASS "FW-80" "regra IIS-WebServerRole-HTTP-In-TCP habilitada" }
  else { Write-Linha NAO_MEDIDO "FW-80" "regra IIS-WebServerRole-HTTP-In-TCP ausente ou desligada: o lin-app01 pode nao alcancar a porta 80 (a sonda mede)" }
  # CRL delta tem "+" no nome; o filtro de requisicao do IIS recusa "+" sem
  # allowDoubleEscaping.
  $r = Invoke-Nativo $script:AppCmd @("list", "config", $vd, "-section:system.webServer/security/requestFiltering")
  if (($r.Saida -join " ") -match 'allowDoubleEscaping="true"') { Write-Linha PASS "IIS-ESCAPE" "allowDoubleEscaping ja true em $vd"; return }
  $r = Invoke-Nativo $script:AppCmd @("set", "config", $vd, "-section:system.webServer/security/requestFiltering", "/allowDoubleEscaping:true", "/commit:apphost")
  if ($r.Rc -ne 0) { Write-Linha FAIL "IIS-ESCAPE" "appcmd set config rc=$($r.Rc)"; return }
  Set-Campo $Est "doubleEscapingLigado" $vd; Save-Estado $Est
  Write-Linha PASS "IIS-ESCAPE" "allowDoubleEscaping=true em $vd (commit apphost)"
}

function Get-OcspConfigDaCa($Adm, [byte[]]$CaDer) {
  $alvo = Get-Sha256Hex $CaDer
  foreach ($c in $Adm.OCSPCAConfigurationCollection) {
    try { if ((Get-Sha256Hex ([byte[]]$c.CACertificate)) -eq $alvo) { return $c } } catch { }
  }
  $null
}

function Set-OnlineResponder($Ca, [byte[]]$CaDer, [string]$BaseCrl, [string]$DeltaCrl, $Est) {
  $r = Invoke-Nativo $script:AppCmd @("list", "app", "$($script:Site)/ocsp")
  if (@($r.Saida | Where-Object { $_ -match "^APP" }).Count -eq 0) {
    Import-Module ADCSDeployment
    try {
      Install-AdcsOnlineResponder -Force | Out-Null
      Set-Campo $Est "onlineResponderConfigurado" $true; Save-Estado $Est
      Write-Linha PASS "OCSP-FUNCAO" "Install-AdcsOnlineResponder concluido"
    } catch { Write-Linha FAIL "OCSP-FUNCAO" ("Install-AdcsOnlineResponder: " + $_.Exception.Message); return }
  } else { Write-Linha PASS "OCSP-FUNCAO" "Online Responder ja configurado (app $($script:Site)/ocsp existe)" }

  $adm = New-Object -ComObject CertAdm.OCSPAdmin
  $adm.GetConfiguration($env:COMPUTERNAME, $true)
  $cfg = Get-OcspConfigDaCa $adm $CaDer
  if ($null -eq $cfg) {
    $nome = "m100-f9b " + $Ca.Nome
    $cfg = $adm.OCSPCAConfigurationCollection.CreateCAConfiguration($nome, $CaDer)
    $cfg.HashAlgorithm = "SHA256"
    $cfg.SigningFlags = $script:OcspSigningFlags
    $cfg.SigningCertificateTemplate = "OCSPResponseSigning"
    $cfg.CAConfig = $Ca.Config
    $cfg.ReminderDuration = 90
    $cfg.ProviderCLSID = $script:OcspProvider
    $props = New-Object -ComObject CertAdm.OCSPPropertyCollection
    try { $props.InitializeFromProperties($null) } catch { }
    [void]$props.CreateProperty("BaseCrlUrls", [string[]]@($BaseCrl))
    if ($DeltaCrl) { [void]$props.CreateProperty("DeltaCrlUrls", [string[]]@($DeltaCrl)) }
    [void]$props.CreateProperty("RefreshTimeOut", [int]$script:OcspRefreshMs)
    $cfg.ProviderProperties = $props.GetAllProperties()
    $adm.SetConfiguration($env:COMPUTERNAME, $true)
    Set-Campo $Est "ocspConfig" $nome; Save-Estado $Est
    Write-Linha PASS "OCSP-CONFIG" "configuracao '$nome' criada: base=$BaseCrl delta=$DeltaCrl refresh=$($script:OcspRefreshMs) ms flags=0x$('{0:X}' -f $script:OcspSigningFlags)"
    Restart-Service -Name OCSPSvc -Force
  } else { Write-Linha PASS "OCSP-CONFIG" "ja existe configuracao para esta CA: '$($cfg.Identifier)' (nao alterada)" }

  # O responder pede o certificado de assinatura sozinho; espera ate ele
  # aparecer e o ErrorCode da configuracao ficar 0.
  $fim = (Get-Date).AddSeconds($EsperaOcspSegundos)
  $ok = $false; $ultimo = ""
  while ((Get-Date) -lt $fim) {
    $adm = New-Object -ComObject CertAdm.OCSPAdmin
    $adm.GetConfiguration($env:COMPUTERNAME, $true)
    $c = Get-OcspConfigDaCa $adm $CaDer
    if ($null -ne $c) {
      $err = $c.ErrorCode; $sc = $c.SigningCertificate
      $ultimo = "ErrorCode=0x{0:X} assinatura={1}" -f $err, ($(if ($sc) { "presente" } else { "ausente" }))
      if ($err -eq 0 -and $sc) {
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [byte[]]$sc)
        Write-Linha PASS "OCSP-ASSINA" ("certificado de assinatura " + $x.Subject + " serial " + (Format-Serial $x.SerialNumber) + " ate " + $x.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
        $ok = $true; break
      }
    }
    Start-Sleep -Seconds 10
  }
  if (-not $ok) { Write-Linha FAIL "OCSP-ASSINA" "sem certificado de assinatura valido em $EsperaOcspSegundos s ($ultimo)" }
}

function Test-VerifyUrlFetch([string]$Nome, [string]$Arquivo, [string]$Esperado) {
  # certutil -verify -urlfetch: busca CDP, AIA e OCSP como um cliente Windows.
  $r = Invoke-Nativo "certutil" @("-verify", "-urlfetch", $Arquivo)
  $txt = $r.Saida
  $txt | Where-Object { $_ -match 'Verified "|Failed "|OCSP|CRL|revoked|CRYPT_E|CERT_TRUST_IS_REVOKED|Leaf certificate' } |
    Select-Object -First 40 | ForEach-Object { Say ("#   " + $_.Trim()) }
  $revog = @($txt | Where-Object { $_ -match "CRYPT_E_REVOKED|CERT_TRUST_IS_REVOKED|certificate is revoked" }).Count -gt 0
  $ocspOk = @($txt | Where-Object { $_ -match '^\s*Verified "OCSP"' }).Count -gt 0
  $crlOk = @($txt | Where-Object { $_ -match '^\s*Verified "Base CRL' }).Count -gt 0
  if (-not $ocspOk) { Write-Linha NAO_MEDIDO "WIN-OCSP-$Nome" "certutil -urlfetch sem 'Verified ""OCSP""' (busca do OCSP nao confirmada)" }
  else { Write-Linha PASS "WIN-OCSP-$Nome" "certutil -urlfetch buscou e verificou a resposta OCSP" }
  if (-not $crlOk) { Write-Linha NAO_MEDIDO "WIN-CRL-$Nome" "certutil -urlfetch sem 'Verified ""Base CRL' " }
  else { Write-Linha PASS "WIN-CRL-$Nome" "certutil -urlfetch buscou e verificou a CRL base" }
  $obs = $(if ($revog) { "revoked" } else { "good" })
  if ($obs -eq $Esperado) { Write-Linha PASS "WIN-REVOG-$Nome" "cliente Windows ve $obs (esperado $Esperado)" }
  else { Write-Linha FAIL "WIN-REVOG-$Nome" "cliente Windows ve $obs, esperado $Esperado" }
}

function Test-CrlHttp([string]$Nome, [byte[]]$Der, [string]$Esperado) {
  # Le a CRL pela URL do proprio leaf, como cliente, e procura o serial.
  $u = Get-LeafUrls $Der
  $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $Der)
  $serial = Format-Serial $x.SerialNumber
  foreach ($c in @($u.Cdp | Where-Object { $_ -like "http*" })) {
    try {
      $seriais = Get-CrlSeriais (Get-Url $c)
      $obs = $(if ($seriais -contains $serial) { "revoked" } else { "good" })
      if ($obs -eq $Esperado) { Write-Linha PASS "CRL-$Nome" "$c : serial $serial -> $obs ($($seriais.Count) seriais na CRL)" }
      else { Write-Linha FAIL "CRL-$Nome" "$c : serial $serial -> $obs, esperado $Esperado" }
    } catch { Write-Linha FAIL "CRL-$Nome" "$c : $($_.Exception.Message)" }
  }
}

function Publish-ParaSonda([string]$Nome, [byte[]]$Der, [byte[]]$CaDer) {
  # Leaf e CA (publicos) para a sonda do lin-app01 baixar. Extensao .cer: o
  # IIS ja serve .cer; .pem daria 404.3 (MIME nao registrado).
  $dir = Join-Path $script:CertEnroll "m100-f9b"
  if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
  Set-Content -Encoding ASCII -NoNewline -Path (Join-Path $dir "leaf-$Nome-pem.cer") -Value (ConvertTo-Pem $Der)
  Set-Content -Encoding ASCII -NoNewline -Path (Join-Path $dir "ca-pem.cer") -Value (ConvertTo-Pem $CaDer)
  Say "# para a sonda (lin-app01): http://$HostPki/CertEnroll/m100-f9b/leaf-$Nome-pem.cer e http://$HostPki/CertEnroll/m100-f9b/ca-pem.cer"
  Say "# confira a ancora: sha256 da CA = $(Get-Sha256Hex $CaDer)"
}

# ---------------------------------------------------------------------------
# Acoes
# ---------------------------------------------------------------------------

function Invoke-Estado {
  $ca = Get-CaInfo
  Say ("# CA ativa=" + $ca.Ativa + " config=" + $ca.Config + " CAType=" + $ca.Tipo + " CRLDeltaPeriodUnits=" + $ca.DeltaUnits)
  Say ("# CRLPublicationURLs: " + ($ca.Cdp -join " | "))
  Say ("# CACertPublicationURLs: " + ($ca.Aia -join " | "))
  $est = Get-Estado
  if ($null -eq $est) { Say "# estado.json ausente: este script nunca mudou esta CA" }
  else { Say "# estado.json:"; Say ($est | ConvertTo-Json -Depth 6) }
}

function Invoke-Publicar {
  if (-not (Test-Path $script:Pasta)) { New-Item -ItemType Directory -Path $script:Pasta | Out-Null }
  $ca = Get-CaInfo
  Say ("# CA " + $ca.Config + " CAType=" + $ca.Tipo + " (0 = Enterprise Root)")
  $caDer = Get-CaCertDer
  Say ("# CA sha256=" + (Get-Sha256Hex $caDer))
  $est = Get-Estado
  if ($null -eq $est) {
    # Estado original, so na primeira vez: e o que o rollback restaura.
    $reg = Join-Path $script:Pasta "backup-ca-config.reg"
    $r = Invoke-Nativo "reg" @("export", ($ca.Chave -replace "^HKLM:", "HKLM"), $reg, "/y")
    if ($r.Rc -ne 0) { Write-Linha FAIL "BACKUP" "reg export rc=$($r.Rc)"; return }
    $est = New-Object PSObject -Property @{
      criado_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); ca = $ca.Config
      CRLPublicationURLs_original = @($ca.Cdp); CACertPublicationURLs_original = @($ca.Aia)
      templates_original = @(Get-CaTemplates); backupReg = $reg
      templatesAdicionados = @(); leafs = @()
    }
    Save-Estado $est
    Write-Linha PASS "BACKUP" "estado original em $($script:ArqEstado) e $reg"
  } else { Write-Linha PASS "BACKUP" "estado.json de $($est.criado_utc) mantido (rerun)" }

  # Controle negativo: leaf ANTES, com a CA ainda sem URL. Num rerun com a CA
  # ja configurada, reaproveita o leaf ANTES da primeira rodada.
  $jaConfigurada = (Test-ListaIgual $ca.Cdp (Merge-PublicacaoUrls $ca.Cdp (Get-DesejadasCdp))) -and (Test-ListaIgual $ca.Aia (Merge-PublicacaoUrls $ca.Aia (Get-DesejadasAia)))
  $arqAntes = Join-Path $script:Pasta "leaf-antes.cer"
  if (-not $jaConfigurada) {
    $derAntes = New-LeafTeste "antes" $ca $est
    Test-LeafSemUrl "antes" $derAntes
  } elseif (Test-Path $arqAntes) {
    Test-LeafSemUrl "antes" ([IO.File]::ReadAllBytes($arqAntes))
  } else { Write-Linha NAO_MEDIDO "NEG-antes" "CA ja configurada e sem leaf ANTES guardado: controle negativo nao reproduzivel nesta rodada" }

  Set-Publicacao $ca $est | Out-Null
  Set-TemplateOcsp $est
  Restart-Ca
  Set-ArquivoAia $ca $caDer $est
  Set-IisCertEnroll $est
  $derDepois = New-LeafTeste "depois" $ca $est
  Test-LeafDeEmpresa "depois" $derDepois $caDer
  # Os dois leafs para a sonda do lin-app01: o ANTES tem de dar CRL/OCSP NA, o
  # DEPOIS, PASS. E a diferenca vista por um cliente Linux, fora do Windows.
  if (Test-Path $arqAntes) { Publish-ParaSonda "antes" ([IO.File]::ReadAllBytes($arqAntes)) $caDer }
  Publish-ParaSonda "depois" $derDepois $caDer

  $u = Get-LeafUrls $derDepois
  $base = @($u.Cdp | Where-Object { $_ -like "http*" } | Select-Object -First 1)
  if ($base.Count -eq 0) { Write-Linha FAIL "OCSP-CONFIG" "sem CDP http no leaf DEPOIS: nao ha CRL para o responder"; return }
  $delta = ""
  if ($ca.DeltaUnits -gt 0) {
    try {
      $crlBase = Get-Url $base[0]
      $fresh = Find-DerExtensao $crlBase $script:OidFreshest
      if ($null -ne $fresh) { $delta = @(Get-DerUris $fresh | Where-Object { $_ -like "http*" } | Select-Object -First 1) -join "" }
    } catch { }
    if ($delta) { Say "# CRL base aponta delta (Freshest CRL): $delta" }
    else { Write-Linha NAO_MEDIDO "CRL-DELTA" "CRLDeltaPeriodUnits=$($ca.DeltaUnits) mas a CRL base nao traz Freshest CRL http" }
  }
  Set-OnlineResponder $ca $caDer $base[0] $delta $est
  Test-VerifyUrlFetch "depois" (Join-Path $script:Pasta "leaf-depois.cer") "good"
}

function Invoke-EmitirTeste {
  $est = Get-Estado
  if ($null -eq $est) { Say "uso: rode -Acao Publicar antes"; exit 2 }
  $ca = Get-CaInfo
  $caDer = Get-CaCertDer
  $der = New-LeafTeste "revogar" $ca $est
  Test-LeafDeEmpresa "revogar" $der $caDer
  Test-CrlHttp "revogar" $der "good"
  Test-VerifyUrlFetch "revogar" (Join-Path $script:Pasta "leaf-revogar.cer") "good"
  Publish-ParaSonda "revogar" $der $caDer
}

function Invoke-Revogar {
  $est = Get-Estado
  if ($null -eq $est) { Say "uso: rode -Acao Publicar e -Acao EmitirTeste antes"; exit 2 }
  $leaf = @($est.leafs | Where-Object { $_.nome -eq "revogar" } | Select-Object -Last 1)
  if ($leaf.Count -eq 0) { Say "uso: rode -Acao EmitirTeste antes"; exit 2 }
  $ca = Get-CaInfo
  $der = [IO.File]::ReadAllBytes($leaf[0].arquivo)
  $r = Invoke-Nativo "certutil" @("-config", $ca.Config, "-revoke", $leaf[0].serial, "1")
  if ($r.Rc -ne 0) { Write-Linha FAIL "REVOGA" "certutil -revoke $($leaf[0].serial) rc=$($r.Rc): $($r.Saida -join ' ')"; return }
  Write-Linha PASS "REVOGA" "serial $($leaf[0].serial) revogado (motivo 1, keyCompromise)"
  Set-Campo $leaf[0] "revogado_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
  $r = Invoke-Nativo "certutil" @("-crl")
  if ($r.Rc -eq 0) { Write-Linha PASS "CRL-PUBLICADA" "certutil -crl rc=0" } else { Write-Linha FAIL "CRL-PUBLICADA" "certutil -crl rc=$($r.Rc)" }
  Test-CrlHttp "revogado" $der "revoked"
  # Cache do cliente Windows: sem isso o -urlfetch pode reler a CRL velha.
  Invoke-Nativo "certutil" @("-urlcache", "*", "delete") | Out-Null
  Invoke-Nativo "certutil" @("-setreg", "chain\ChainCacheResyncFiletime", "@now") | Out-Null
  # O responder rele a CRL a cada RefreshTimeOut (1 min): espera com folga.
  $espera = [int]($script:OcspRefreshMs / 1000) + 30
  Say "# esperando $espera s para o Online Responder reler a CRL"
  Start-Sleep -Seconds $espera
  Test-VerifyUrlFetch "revogado" $leaf[0].arquivo "revoked"
  Say "# agora, no lin-app01: sonda-pki.sh ... --esperado revoked (ver APLICAR-F9B.md, passo 5)"
}

# Dot-source (teste offline) carrega so as funcoes.
if ($MyInvocation.InvocationName -eq ".") { return }

Say ("# adcs-empresa-v1 acao=$Acao host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say "uso: rode em PowerShell como administrador"; exit 2
}
if ((Get-Service -Name CertSvc -ErrorAction SilentlyContinue).Status -ne "Running") { Say "pre-condicao: CertSvc nao esta Running neste host"; exit 2 }

try {
  switch ($Acao) {
    "Estado" { Invoke-Estado }
    "Publicar" { Invoke-Publicar }
    "EmitirTeste" { Invoke-EmitirTeste }
    "Revogar" { Invoke-Revogar }
  }
} catch {
  Write-Linha FAIL "EXCECAO" ($_.Exception.Message + " (linha " + $_.InvocationInfo.ScriptLineNumber + ")")
}
Say ("# fim adcs-empresa-v1 acao=$Acao falhas=" + $script:Falhas + " nao_medido=" + $script:NaoMedido)
if ($script:Falhas -gt 0) { exit 1 }
if ($script:NaoMedido -gt 0) { exit 3 }
exit 0
