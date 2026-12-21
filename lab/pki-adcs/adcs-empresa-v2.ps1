# adcs-empresa-v2.ps1 - Missao 100, F-9d (t_9addd02e) sobre o F-9b (t_2237a278).
# ESCREVE NA CA DO LAB, e SO nela.
#
# Deixa a CA "Delinea Lab Issuing CA" (Enterprise Root, DC01, delinea.lab)
# como uma CA de empresa: CDP e AIA publicados por HTTP, URL de OCSP no AIA e o
# Online Responder com uma configuracao de revogacao para a CA. Escrita
# autorizada pelo H1 SO no lab descartavel (Skytap, delinea.lab).
#
# O que mudou do v1 (revisao F-9c, t_f16d83ef, NAO PASSA):
#  1 TRAVA DO ALVO: antes de qualquer escrita confere host DC01, dominio
#    delinea.lab, CA "Delinea Lab Issuing CA" Enterprise Root autoassinada, o
#    sha256 do certificado da CA (-CaSha256, lido no passo 1 do APLICAR) e o
#    estado.json (versao, host, CA, sha256). Divergiu: rc=2 e nada escrito.
#    Host, dominio, CA e template sao constantes, nao parametros.
#  2 POSSE INDIVIDUAL: cada arquivo, pasta, ACE, template, configuracao OCSP e
#    certificado de assinatura que este script cria fica no estado.json ANTES
#    da escrita (intencao), com sha256 do original e copia em backup\ quando
#    sobrescreve. O desfazer so mexe no que tem dono registrado e recusa o que
#    mudou fora daqui. Nada de apagar por EKU, data ou CN.
#  3 MINIMO PRIVILEGIO: a ACL do template OCSPResponseSigning e lida (falha de
#    leitura = FAIL, nada concedido); concede SO Enroll (sem AutoEnrollment) a
#    conta do DC e confere que a DACL relida e a anterior mais UMA ACE.
#    allowDoubleEscaping so com CRL delta ligada. Nao mexe em cache de URL do
#    usuario nem em chain\ChainCacheResyncFiletime.
#  4 IDEMPOTENCIA: rerun do Publicar nao reinicia CertSvc nem emite leaf de
#    novo; EmitirTeste reaproveita o leaf registrado (mesmo serial); Revogar
#    consulta o banco da CA (Disposition) e o estado antes de revogar, e grava
#    cada passo (pedido, revogado, CRL publicada) para retomar.
#  5 FORMATO REAL: o certreq grava Base64 por padrao; todo certificado lido de
#    arquivo passa por Read-CertArquivo (DER, PEM ou Base64 sem cabecalho),
#    tambem no rerun. Leaf de empresa exige caIssuers HTTP. O veredito do
#    cliente Windows so e PASS com observacao explicita (rc e linhas do
#    certutil); sem leitura e NAO_MEDIDO, nunca "good".
#
# Acoes (-Acao):
#   Estado       so le: CA, URLs, divergencias da trava e o estado.json.
#   Publicar     1) trava; 2) estado original (estado.json e reg export);
#                3) leaf ANTES (controle negativo; invalido = para ANTES de
#                alterar a CA); 4) CRLPublicationURLs e CACertPublicationURLs;
#                5) template OCSPResponseSigning + Enroll da conta do DC;
#                6) restart do CertSvc e certutil -crl SO se o registro mudou;
#                7) .crt da CA e diretorio virtual CertEnroll no IIS; 8) leaf
#                DEPOIS; 9) PEMs para a sonda; 10) Online Responder.
#   EmitirTeste  leaf para o teste de revogacao (um so: rerun reaproveita).
#   Revogar      revoga o leaf de teste (motivo 1), publica a CRL e mede CRL
#                e OCSP.
#
# Rollback: adcs-empresa-desfazer-v2.ps1 (le o mesmo estado.json).
# Saida: linhas "PASS|FAIL|NAO_MEDIDO ITEM detalhe". rc: 0 = so PASS;
# 1 = algum FAIL; 2 = uso/pre-condicao/trava (nada escrito); 3 = sem FAIL, com
# NAO_MEDIDO. Nenhum segredo entra nem sai: so certificados publicos, CRL e
# URLs. A chave de cada leaf de teste nasce nao exportavel e o pedido e apagado.
#
# Uso, no DC01, PowerShell como administrador do dominio:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v2.ps1 -Acao Publicar -CaSha256 <sha256 da CA do passo 1>
param(
  [ValidateSet("Estado", "Publicar", "EmitirTeste", "Revogar")]
  [string]$Acao = "Estado",
  [string]$CaSha256 = "",
  [int]$EsperaOcspSegundos = 240
)

$ErrorActionPreference = "Stop"
$script:Falhas = 0
$script:NaoMedido = 0
$script:Versao = "f9d-v2"
# Alvo UNICO (F-9c item 1). Constantes: nao ha parametro que aponte outro alvo.
$script:LabComputador = "DC01"
$script:LabDominio = "delinea.lab"
$script:LabCa = "Delinea Lab Issuing CA"
$script:LabCaTipo = 0                       # ENUM_ENTERPRISE_ROOTCA
$script:HostPki = "dc01.delinea.lab"
$script:DominioLeaf = "delinea.lab"
$script:TemplateLeaf = "WebServer"
$script:TemplatesNossos = @("WebServer", "OCSPResponseSigning")
$script:Pasta = Join-Path $env:ProgramData "atlas-m100-f9b"
$script:ArqEstado = Join-Path $script:Pasta "estado.json"
$script:DirBackup = Join-Path $script:Pasta "backup"
$script:CertEnroll = Join-Path $env:SystemRoot "System32\CertSrv\CertEnroll"
$script:DirSonda = Join-Path $script:CertEnroll "m100-f9b"
$script:AppCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"
$script:Site = "Default Web Site"
# Online Responder: flags de assinatura (IOCSPCAConfiguration::SigningFlags,
# learn.microsoft.com, certadm.h): SILENT 0x1 | AUTORENEWAL 0x4 |
# FORCE_ISSUER_ISCA 0x8 | AUTODISCOVER 0x10 | RESPONDER_ID_KEYHASH 0x40 |
# AUTOENROLLMENT 0x200. Certificado de assinatura delegado, do template
# OCSPResponseSigning, emitido pela propria CA.
$script:OcspSigningFlags = 0x25D
# RefreshTimeOut do provedor e em MILISSEGUNDOS (PKISolutions/pkix.net,
# OcspResponderRevocationConfiguration.cs: minutos * 60000). 1 minuto no lab.
$script:OcspRefreshMs = 60000
$script:OcspProvider = "{4956d17f-88fd-4198-b287-1e6e65883b19}"
# Direito estendido "Certificate-Enrollment" (schema do AD). So Enroll: o guia
# da Microsoft para o Online Responder pede Read e Enroll ao computador; Read
# os Authenticated Users ja tem. AutoEnrollment (a05b8cc2-...) NAO e concedido.
$script:GuidEnroll = "0E10C968-78FB-11D2-90D4-00C04F79DC55"
# Request.Disposition no banco da CA (certsrv.h): 20 emitido, 21 revogado.
$script:DispEmitido = 20
$script:DispRevogado = 21

# ---------------------------------------------------------------------------
# Funcoes puras (sem efeito no host). O teste offline as carrega com
# dot-source: testar-adcs-empresa-v2.ps1.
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

$script:OidSki = "551D0E"              # 2.5.29.14 Subject Key Identifier
$script:OidAki = "551D23"              # 2.5.29.35 Authority Key Identifier

function Format-Sha([string]$S) { ($S -replace "[^0-9A-Fa-f]", "").ToUpperInvariant() }

function Get-UrlsHttpPublicadas([string[]]$Entradas) {
  # Entradas http que ENTRAM no certificado: flag 2 (CDP/caIssuers) ou 32
  # (OCSP). Entrada http com flag 0 existe por padrao e nao vai para o leaf.
  $r = New-Object System.Collections.ArrayList
  foreach ($e in @($Entradas)) {
    if ("$e" -match "^(\d+):\s*(https?://.*)$") {
      if (([int]$Matches[1] -band 34) -ne 0) { [void]$r.Add("$e") }
    }
  }
  # Sem virgula: quem chama embrulha em @() (lista de lista mede-se no T14).
  $r.ToArray()
}

function Read-CertArquivo([byte[]]$B) {
  # Certificado lido de arquivo NO FORMATO REAL (F-9c item 5): o certreq grava
  # Base64 com cabecalho por padrao, o certutil -ca.cert grava DER. Devolve o
  # DER e o formato visto; qualquer outra coisa e erro, nunca bytes crus.
  if ($null -eq $B -or $B.Length -lt 4) { throw "certificado: arquivo vazio ou curto" }
  $formato = ""; $der = $null
  if ($B[0] -eq 0x30) {
    $der = $B; $formato = "DER"
  } else {
    $txt = [Text.Encoding]::ASCII.GetString($B)
    $ini = "-----BEGIN CERTIFICATE-----"; $fim = "-----END CERTIFICATE-----"
    $i = $txt.IndexOf($ini)
    if ($i -ge 0) {
      $j = $txt.IndexOf($fim, $i)
      if ($j -lt 0) { throw "certificado: PEM sem END CERTIFICATE" }
      if ($txt.IndexOf($ini, $j) -ge 0) { throw "certificado: arquivo com mais de um certificado" }
      $corpo = $txt.Substring($i + $ini.Length, $j - $i - $ini.Length); $formato = "PEM"
    } else { $corpo = $txt; $formato = "BASE64" }
    $limpo = $corpo -replace "\s", ""
    if ($limpo -notmatch "^[A-Za-z0-9+/]+={0,2}$") { throw "certificado: nem DER nem Base64 ($formato)" }
    $der = [Convert]::FromBase64String($limpo)
  }
  $t = Read-DerTlv $der 0
  if ($t.Tag -ne 0x30 -or $t.Fim -ne $der.Length) { throw "certificado: DER nao e um SEQUENCE unico ($formato)" }
  New-Object PSObject -Property @{ Der = $der; Formato = $formato }
}

function Get-CertNomes([byte[]]$Der) {
  # Campos do TBSCertificate para VINCULAR leaf e emissor: serial, emissor e
  # sujeito (bytes do Name), SPKI, SKI e AKI (keyIdentifier).
  $c = Read-DerTlv $Der 0
  $tbs = (Get-DerFilhos $Der $c.Ini $c.Fim)[0]
  $f = Get-DerFilhos $Der $tbs.Ini $tbs.Fim
  $k = 0
  if ($f[0].Tag -eq 0xA0) { $k = 1 }
  if ($f[$k].Tag -ne 0x02) { throw "DER: TBSCertificate sem serial INTEGER" }
  $ski = ""; $aki = ""
  $e = Find-DerExtensao $Der $script:OidSki
  if ($null -ne $e) { $t = Read-DerTlv $e 0; $ski = ConvertTo-HexDer (Get-DerBytes $e $t) }
  $e = Find-DerExtensao $Der $script:OidAki
  if ($null -ne $e) {
    $s = Read-DerTlv $e 0
    foreach ($x in (Get-DerFilhos $e $s.Ini $s.Fim)) { if ($x.Tag -eq 0x80) { $aki = ConvertTo-HexDer (Get-DerBytes $e $x) } }
  }
  New-Object PSObject -Property @{
    Serial = (Format-Serial (ConvertTo-HexDer (Get-DerBytes $Der $f[$k])))
    Emissor = (ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 2]))
    Sujeito = (ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 4]))
    Spki = (ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 5]))
    Ski = $ski; Aki = $aki
  }
}

function Get-FaltasLeafEmpresa($U, [string]$HostEsperado) {
  # O que falta para o leaf ser de empresa (F-9c item 5: caIssuers HTTP e
  # exigido, nao so "algum caIssuers"). Devolve pares Item/Msg; vazio = completo.
  $r = New-Object System.Collections.ArrayList
  if (@($U.Cdp | Where-Object { $_ -like "http://*" }).Count -eq 0) {
    [void]$r.Add((New-Object PSObject -Property @{ Item = "CDP"; Msg = "leaf sem URL http no CRL Distribution Points" }))
  }
  if (@($U.CaIssuers | Where-Object { $_ -like "http://*" }).Count -eq 0) {
    [void]$r.Add((New-Object PSObject -Property @{ Item = "AIA"; Msg = ("leaf sem caIssuers http no AIA; caIssuers=[" + (@($U.CaIssuers) -join ", ") + "]") }))
  }
  $esperada = "http://$HostEsperado/ocsp"
  if (@($U.Ocsp) -notcontains $esperada) {
    [void]$r.Add((New-Object PSObject -Property @{ Item = "OCSPURL"; Msg = ("AIA sem OCSP $esperada; OCSP=[" + (@($U.Ocsp) -join ", ") + "]") }))
  }
  # Sem virgula: quem chama embrulha em @() (lista de lista mede-se no T14).
  $r.ToArray()
}

function Test-FatosDoLab($F) {
  # TRAVA DO ALVO (F-9c item 1). Recebe os fatos lidos do host e devolve as
  # divergencias; qualquer uma impede toda escrita (rc=2).
  $d = New-Object System.Collections.ArrayList
  if ("$($F.Computador)" -ine $script:LabComputador) { [void]$d.Add("host '$($F.Computador)', esperado $($script:LabComputador)") }
  if (-not $F.ParteDoDominio -or "$($F.Dominio)" -ine $script:LabDominio) { [void]$d.Add("dominio '$($F.Dominio)' (membro=$($F.ParteDoDominio)), esperado $($script:LabDominio)") }
  if (("$($F.Computador).$($F.Dominio)") -ine $script:HostPki) { [void]$d.Add("FQDN '$($F.Computador).$($F.Dominio)', esperado $($script:HostPki)") }
  if ("$($F.CaNome)" -cne $script:LabCa) { [void]$d.Add("CA ativa '$($F.CaNome)', esperada '$($script:LabCa)'") }
  if ($null -eq $F.CaTipo -or "$($F.CaTipo)" -ne "$($script:LabCaTipo)") { [void]$d.Add("CAType '$($F.CaTipo)', esperado $($script:LabCaTipo) (Enterprise Root)") }
  if ("$($F.CaServidor)" -ine $script:HostPki) { [void]$d.Add("CAServerName '$($F.CaServidor)', esperado $($script:HostPki)") }
  if ("$($F.CaSujeitoCn)" -cne $script:LabCa) { [void]$d.Add("certificado da CA com CN '$($F.CaSujeitoCn)', esperado '$($script:LabCa)'") }
  if ([string]::IsNullOrEmpty($F.CaSujeitoHex) -or $F.CaSujeitoHex -ne $F.CaEmissorHex) { [void]$d.Add("certificado da CA nao e autoassinado (Enterprise Root de uma camada esperada)") }
  $esp = Format-Sha $F.CaShaEsperado
  if ($esp -eq "") { [void]$d.Add("sem -CaSha256 (o sha256 da CA medido no passo 1): sem ancora, nada e escrito") }
  elseif ($esp -ne (Format-Sha $F.CaSha256)) { [void]$d.Add("sha256 da CA $($F.CaSha256) difere do -CaSha256 informado") }
  if ("$($F.TemplateLeaf)" -cne "WebServer") { [void]$d.Add("template do leaf '$($F.TemplateLeaf)', esperado WebServer") }
  $e = $F.Estado
  if ($null -ne $e) {
    if ("$($e.versao)" -cne $script:Versao) { [void]$d.Add("estado.json de versao '$($e.versao)', esperado $($script:Versao)") }
    if ("$($e.host)" -ine "$($F.Computador)") { [void]$d.Add("estado.json do host '$($e.host)'") }
    if ("$($e.ca)" -cne "$($F.CaConfig)") { [void]$d.Add("estado.json da CA '$($e.ca)', ativa '$($F.CaConfig)'") }
    if ((Format-Sha $e.ca_sha256) -ne (Format-Sha $F.CaSha256)) { [void]$d.Add("estado.json de outro certificado de CA ($($e.ca_sha256))") }
    if ("$($e.templateLeaf)" -cne "WebServer") { [void]$d.Add("estado.json com template '$($e.templateLeaf)'") }
  } else {
    $http = @($F.UrlsHttpNaCa)
    if ($http.Count -gt 0) { [void]$d.Add("CA ja publica URL http sem estado.json deste script (estado divergente): " + ($http -join " | ")) }
    if ($F.DirSondaExiste) { [void]$d.Add("$($script:DirSonda) ja existe sem estado.json deste script (pasta alheia)") }
    if ($F.PastaEstadoComArquivos) { [void]$d.Add("$($script:Pasta) tem arquivos e nao tem estado.json (estado divergente)") }
  }
  # Sem virgula: quem chama embrulha em @() (lista de lista mede-se no T14).
  $d.ToArray()
}

function Test-LeafVinculado($Reg, [byte[]]$Der, [byte[]]$CaDer, $Linha) {
  # Serial e arquivo VINCULADOS ao leaf de teste e ao emissor (F-9c item 1):
  # o arquivo e o registrado (sha256), o serial e o registrado, o emissor e a
  # CA do lab (nome E chave: AKI = SKI da CA) e o banco da CA diz o mesmo para
  # o RequestId. Devolve as divergencias.
  $d = New-Object System.Collections.ArrayList
  $n = Get-CertNomes $Der; $c = Get-CertNomes $CaDer
  if ($n.Serial -ne "$($Reg.serial)") { [void]$d.Add("serial do arquivo $($n.Serial), registrado $($Reg.serial)") }
  if ((Get-Sha256Hex $Der) -ne "$($Reg.sha256)") { [void]$d.Add("sha256 do arquivo difere do registrado na emissao") }
  if ($n.Emissor -ne $c.Sujeito) { [void]$d.Add("emissor do leaf nao e o sujeito da CA do lab") }
  if ($n.Aki -eq "" -or $n.Aki -ne $c.Ski) { [void]$d.Add("AKI do leaf '$($n.Aki)' difere do SKI da CA '$($c.Ski)' (outra chave de CA)") }
  if ((Get-Sha256Hex $CaDer) -ne "$($Reg.emissor_sha256)") { [void]$d.Add("leaf registrado sob outra CA ($($Reg.emissor_sha256))") }
  if ($null -eq $Linha) { [void]$d.Add("banco da CA sem linha para RequestId $($Reg.requestId)") }
  else {
    if ("$($Linha.RequestId)" -ne "$($Reg.requestId)") { [void]$d.Add("banco da CA: RequestId $($Linha.RequestId), registrado $($Reg.requestId)") }
    if ((Format-Serial "$($Linha.Serial)") -ne "$($Reg.serial)") { [void]$d.Add("banco da CA: serial $($Linha.Serial) para o RequestId, registrado $($Reg.serial)") }
    if ("$($Linha.CertSha256)" -ne "$($Reg.sha256)") { [void]$d.Add("banco da CA: certificado do RequestId difere do arquivo") }
    if ("$($Linha.CommonName)" -cne "$($Reg.cn)") { [void]$d.Add("banco da CA: CN '$($Linha.CommonName)', registrado '$($Reg.cn)'") }
  }
  # Sem virgula: quem chama embrulha em @() (lista de lista mede-se no T14).
  $d.ToArray()
}

function Get-AcaoRevogar($Linha) {
  # Consulta antes de revogar (F-9c item 4): o banco da CA decide.
  if ($null -eq $Linha) { return "recusar" }
  if ("$($Linha.Disposicao)" -eq "$($script:DispRevogado)") { return "ja-revogado" }
  if ("$($Linha.Disposicao)" -eq "$($script:DispEmitido)") { return "revogar" }
  "recusar"
}

function Get-VeredictoWindows($Rc, [string[]]$Linhas, [string]$Esperado) {
  # Veredito do cliente Windows (certutil -verify -urlfetch) SO com observacao
  # explicita (F-9c item 5). good exige rc=0, "revocation check passed" e um
  # canal verificado; revoked exige a marca de revogado. Sem leitura ou
  # ambiguo: NAO_MEDIDO, nunca good por exclusao.
  $L = @($Linhas | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
  $revog = @($L | Where-Object { $_ -match "CRYPT_E_REVOKED|CERT_TRUST_IS_REVOKED|certificate is revoked" }).Count -gt 0
  $passou = @($L | Where-Object { $_ -match "Leaf certificate revocation check passed" }).Count -gt 0
  $ocspOk = @($L | Where-Object { $_ -match '^\s*Verified "OCSP' }).Count -gt 0
  $crlOk = @($L | Where-Object { $_ -match '^\s*Verified "Base CRL' }).Count -gt 0
  $obs = "sem-leitura"
  if ($L.Count -gt 0 -and $null -ne $Rc) {
    if ($revog -and -not $passou) { $obs = "revoked" }
    elseif ($passou -and -not $revog -and [int]$Rc -eq 0 -and ($ocspOk -or $crlOk)) { $obs = "good" }
    else { $obs = "ambiguo" }
  }
  $estado = "NAO_MEDIDO"
  if ($obs -eq "good" -or $obs -eq "revoked") { $estado = $(if ($obs -eq $Esperado) { "PASS" } else { "FAIL" }) }
  New-Object PSObject -Property @{
    Ocsp = $ocspOk; Crl = $crlOk; Obs = $obs; Estado = $estado
    Detalhe = ("rc=$Rc observado=$obs esperado=$Esperado ocsp_verificado=$ocspOk crl_verificada=$crlOk")
  }
}

function Get-AcesDacl([string]$Sddl) {
  # ACEs da DACL de um SDDL, normalizadas (maiusculas), na ordem.
  $i = $Sddl.IndexOf("D:")
  if ($i -lt 0) { throw "SDDL sem DACL" }
  $r = New-Object System.Collections.ArrayList
  $p = $i + 2; $prof = 0; $ini = -1
  while ($p -lt $Sddl.Length) {
    $ch = $Sddl[$p]
    if ($ch -eq "(") { if ($prof -eq 0) { $ini = $p }; $prof++ }
    elseif ($ch -eq ")") { $prof--; if ($prof -eq 0) { [void]$r.Add($Sddl.Substring($ini, $p - $ini + 1).ToUpperInvariant()) } }
    elseif ($prof -eq 0 -and $ch -eq "S" -and ($p + 1) -lt $Sddl.Length -and $Sddl[$p + 1] -eq ":") { break }
    $p++
  }
  # Sem virgula: quem chama embrulha em @() (lista de lista mede-se no T14).
  $r.ToArray()
}

function Get-AceEnroll([string]$Sid) { ("(OA;;CR;" + $script:GuidEnroll + ";;" + $Sid + ")").ToUpperInvariant() }

function Test-DaclDiferencaUmaAce([string]$Menor, [string]$Maior, [string]$Ace) {
  # $Maior = $Menor + exatamente UMA $Ace; as vizinhas iguais (multiconjunto).
  $a = New-Object System.Collections.ArrayList
  foreach ($x in (Get-AcesDacl $Maior)) { [void]$a.Add($x) }
  $i = $a.IndexOf($Ace.ToUpperInvariant())
  if ($i -lt 0) { return $false }
  $a.RemoveAt($i)
  $b = @(Get-AcesDacl $Menor)
  if ($a.Count -ne $b.Count) { return $false }
  $sa = @($a | Sort-Object); $sb = @($b | Sort-Object)
  for ($k = 0; $k -lt $sa.Count; $k++) { if ($sa[$k] -cne $sb[$k]) { return $false } }
  $true
}

function Get-PlanoRemocaoOcsp([string[]]$Presentes, [string[]]$Originais, [string[]]$Donos) {
  # Certificados de assinatura OCSP que o desfazer pode apagar: SO os que tem
  # dono registrado por este script, estao no repositorio agora e nao estavam
  # la no backup. Nada por EKU, data ou emissor (F-9c item 2).
  $pres = @($Presentes | Where-Object { $_ } | ForEach-Object { "$_".ToUpperInvariant() })
  $orig = @($Originais | Where-Object { $_ } | ForEach-Object { "$_".ToUpperInvariant() })
  $r = New-Object System.Collections.ArrayList
  foreach ($t in @($Donos)) {
    if ([string]::IsNullOrEmpty($t)) { continue }
    $u = $t.ToUpperInvariant()
    if ($pres -notcontains $u) { continue }
    if ($orig -contains $u) { continue }
    if (-not $r.Contains($u)) { [void]$r.Add($u) }
  }
  # Sem virgula: quem chama embrulha em @() (lista de lista mede-se no T14).
  $r.ToArray()
}

function Get-PlanoTemplates([string[]]$Atuais, [string[]]$Originais, [string[]]$Nossos) {
  # Templates que o desfazer tira da CA: os nossos que estao publicados agora e
  # NAO estavam no estado original (gravado antes de qualquer -SetCATemplates).
  @($Nossos | Where-Object { (@($Atuais) -contains $_) -and (@($Originais) -notcontains $_) })
}

function Test-PrecisaReiniciar([bool]$MudouRegistro, $Est) {
  # Restart do CertSvc so com registro mudado agora OU pendente de uma rodada
  # interrompida depois da escrita (F-9c item 4).
  $MudouRegistro -or [bool]$Est.restartPendente
}

# ---------------------------------------------------------------------------
# Saida e estado
# ---------------------------------------------------------------------------

function Say([string]$Texto) {
  # Direto no stdout do processo, fora do pipeline.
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
  if (Test-Path -LiteralPath $script:ArqEstado) { return (Get-Content -Raw -LiteralPath $script:ArqEstado | ConvertFrom-Json) }
  $null
}

function Save-Estado($Est) {
  # Grava em .tmp e troca: queda no meio nao deixa estado.json pela metade.
  $tmp = $script:ArqEstado + ".tmp"
  $Est | ConvertTo-Json -Depth 8 | Set-Content -Encoding ASCII -LiteralPath $tmp
  Move-Item -Force -LiteralPath $tmp -Destination $script:ArqEstado
}

function Set-Campo($Obj, [string]$Nome, $Valor) {
  $Obj | Add-Member -NotePropertyName $Nome -NotePropertyValue $Valor -Force
}

function Get-Mapa($Est, [string]$Mapa, [string]$Chave) {
  $m = $Est.$Mapa
  if ($null -eq $m) { return $null }
  $p = $m.PSObject.Properties[$Chave]
  if ($null -eq $p) { return $null }
  $p.Value
}

function Set-Mapa($Est, [string]$Mapa, [string]$Chave, $Valor) {
  if ($null -eq $Est.$Mapa) { Set-Campo $Est $Mapa (New-Object PSObject) }
  $Est.$Mapa | Add-Member -NotePropertyName $Chave -NotePropertyValue $Valor -Force
}

function Get-ShaArquivo([string]$Caminho) {
  if (Test-Path -LiteralPath $Caminho -PathType Leaf) { return (Get-Sha256Hex ([IO.File]::ReadAllBytes($Caminho))) }
  if (Test-Path -LiteralPath $Caminho) { throw "$Caminho existe e nao e arquivo: recusado" }
  $null
}

# ---------------------------------------------------------------------------
# Posse individual de arquivos e pastas (F-9c item 2). Registro ANTES da
# escrita; original copiado e conferido antes de sobrescrever; o desfazer so
# mexe no que tem dono e nao mudou fora daqui. Testado em container com
# sistema de arquivos real, inclusive interrupcao e nova tentativa.
# ---------------------------------------------------------------------------

function Set-ArquivoPossuido($Est, [string]$Chave, [string]$Caminho, [byte[]]$Bytes) {
  $alvo = Get-Sha256Hex $Bytes
  $e = Get-Mapa $Est "arquivos" $Chave
  $atual = Get-ShaArquivo $Caminho
  if ($null -ne $e) {
    if ("$($e.caminho)" -ne $Caminho -or "$($e.sha256_gravado)" -ne $alvo) { throw "estado registra '$Chave' com outro caminho ou conteudo: recusado" }
    if ($atual -eq $alvo) { return "igual" }
    $permitido = $(if ($e.existia) { "$($e.original_sha256)" } else { $null })
    if ($atual -ne $permitido) { throw "$Caminho mudou fora deste script (sha256 $atual): recusado, nada sobrescrito" }
    # Retomada: a rodada anterior registrou e caiu antes de escrever.
  } else {
    $e = New-Object PSObject -Property @{ caminho = $Caminho; sha256_gravado = $alvo; existia = ($null -ne $atual); original_sha256 = $atual; original_backup = $null }
    if ($atual -eq $alvo) { Set-Mapa $Est "arquivos" $Chave $e; Save-Estado $Est; return "igual" }
    if ($null -ne $atual) {
      if (-not (Test-Path -LiteralPath $script:DirBackup)) { New-Item -ItemType Directory -Path $script:DirBackup | Out-Null }
      $bk = Join-Path $script:DirBackup ($Chave + ".orig")
      $shaBk = Get-ShaArquivo $bk
      if ($null -eq $shaBk) { [IO.File]::Copy($Caminho, $bk); $shaBk = Get-ShaArquivo $bk }
      if ($shaBk -ne $atual) { throw "backup $bk nao confere com o original de ${Caminho}: recusado" }
      $e.original_backup = $bk
    }
    Set-Mapa $Est "arquivos" $Chave $e; Save-Estado $Est
  }
  [IO.File]::WriteAllBytes($Caminho, $Bytes)
  if ((Get-ShaArquivo $Caminho) -ne $alvo) { throw "$Caminho relido difere do gravado" }
  "gravado"
}

function Undo-ArquivoPossuido($E) {
  if ($E.existia -and "$($E.original_sha256)" -eq "$($E.sha256_gravado)") { return "preexistente-igual-mantido" }
  $atual = Get-ShaArquivo "$($E.caminho)"
  if ($null -eq $atual) {
    if ($E.existia) { throw "$($E.caminho) sumiu fora deste script; original preservado em $($E.original_backup)" }
    return "ja-ausente"
  }
  if ($atual -eq "$($E.sha256_gravado)") {
    if ($E.existia) {
      if ((Get-ShaArquivo "$($E.original_backup)") -ne "$($E.original_sha256)") { throw "backup $($E.original_backup) nao confere: nada mexido" }
      [IO.File]::Copy("$($E.original_backup)", "$($E.caminho)", $true)
      if ((Get-ShaArquivo "$($E.caminho)") -ne "$($E.original_sha256)") { throw "$($E.caminho) restaurado nao confere" }
      return "original-restaurado"
    }
    Remove-Item -Force -LiteralPath "$($E.caminho)"
    return "apagado"
  }
  if ($E.existia -and $atual -eq "$($E.original_sha256)") { return "ja-original" }
  throw "$($E.caminho) mudou fora deste script (sha256 $atual): preservado"
}

function New-DirPossuido($Est, [string]$Chave, [string]$Caminho) {
  $e = Get-Mapa $Est "dirs" $Chave
  if (Test-Path -LiteralPath $Caminho) {
    if ($null -eq $e) { throw "$Caminho ja existe e nao foi criado por este script (pasta alheia): recusado" }
    return "existe"
  }
  Set-Mapa $Est "dirs" $Chave (New-Object PSObject -Property @{ caminho = $Caminho; criado = $true }); Save-Estado $Est
  New-Item -ItemType Directory -Path $Caminho | Out-Null
  "criado"
}

function Undo-DirPossuido($E) {
  if (-not (Test-Path -LiteralPath "$($E.caminho)")) { return "ja-ausente" }
  if (-not $E.criado) { return "alheio-mantido" }
  $resto = @(Get-ChildItem -Force -LiteralPath "$($E.caminho)")
  if ($resto.Count -gt 0) { throw "$($E.caminho) nao esta vazia ($($resto.Count) itens que nao sao deste script): preservada" }
  Remove-Item -LiteralPath "$($E.caminho)"
  "apagado"
}

# ---------------------------------------------------------------------------
# Leitura do host (sem escrita)
# ---------------------------------------------------------------------------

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
  # Temporario fora da pasta de estado: a trava roda antes de qualquer escrita.
  $tmp = Join-Path $env:TEMP ("m100f9d-ca-" + [guid]::NewGuid().ToString("N") + ".cer")
  try {
    $r = Invoke-Nativo "certutil" @("-ca.cert", $tmp)
    if ($r.Rc -ne 0 -or -not (Test-Path $tmp)) { throw "certutil -ca.cert falhou (rc=$($r.Rc))" }
    $c = Read-CertArquivo ([IO.File]::ReadAllBytes($tmp))
  } finally { if (Test-Path $tmp) { Remove-Item -Force $tmp } }
  , $c.Der
}

function Get-CaTemplates {
  $r = Invoke-Nativo "certutil" @("-CATemplates")
  if ($r.Rc -ne 0) { throw "certutil -CATemplates falhou (rc=$($r.Rc))" }
  , (ConvertFrom-CaTemplates $r.Saida)
}

function Get-FatosDoLab {
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem
  $ca = Get-CaInfo
  $caDer = Get-CaCertDer
  $nomes = Get-CertNomes $caDer
  $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $caDer)
  $cn = ""
  if ($x.Subject -match "(?:^|,\s*)CN=([^,]+)") { $cn = $Matches[1].Trim() }
  $pastaArqs = $false
  if (Test-Path -LiteralPath $script:Pasta) { $pastaArqs = @(Get-ChildItem -Force -LiteralPath $script:Pasta).Count -gt 0 }
  New-Object PSObject -Property @{
    Computador = $env:COMPUTERNAME; Dominio = $cs.Domain; ParteDoDominio = [bool]$cs.PartOfDomain
    CaNome = $ca.Nome; CaTipo = $ca.Tipo; CaServidor = $ca.Servidor; CaConfig = $ca.Config
    CaSujeitoCn = $cn; CaSujeitoHex = $nomes.Sujeito; CaEmissorHex = $nomes.Emissor
    CaSha256 = (Get-Sha256Hex $caDer); CaShaEsperado = $CaSha256; TemplateLeaf = $script:TemplateLeaf
    Estado = (Get-Estado); UrlsHttpNaCa = @(Get-UrlsHttpPublicadas (@($ca.Cdp) + @($ca.Aia)))
    DirSondaExiste = (Test-Path -LiteralPath $script:DirSonda); PastaEstadoComArquivos = $pastaArqs
    Ca = $ca; CaDer = $caDer
  }
}

function Assert-AlvoDoLab {
  $f = Get-FatosDoLab
  $div = @(Test-FatosDoLab $f)
  if ($div.Count -gt 0) {
    foreach ($x in $div) { Say ("RECUSADO   ALVO           " + $x) }
    Say "# trava do alvo: $($div.Count) divergencia(s); NADA foi escrito"
    exit 2
  }
  Say ("# alvo conferido: " + $f.Computador + "." + $f.Dominio + " CA '" + $f.CaNome + "' Enterprise Root sha256=" + $f.CaSha256)
  $f
}

function Get-LinhaCa([string]$Config, $RequestId) {
  # Banco da CA pelo RequestId (ICertView, sem texto localizado do certutil).
  $rid = 0
  if (-not [int]::TryParse("$RequestId", [ref]$rid)) { return $null }
  $v = New-Object -ComObject CertificateAuthority.View
  $v.OpenConnection($Config)
  $cols = @("RequestID", "SerialNumber", "CommonName", "Request.Disposition", "Request.RevokedWhen", "RawCertificate")
  $v.SetResultColumnCount($cols.Count)
  foreach ($c in $cols) { $v.SetResultColumn($v.GetColumnIndex(0, $c)) }
  $v.SetRestriction($v.GetColumnIndex(0, "RequestID"), 1, 0, $rid)   # CVR_SEEK_EQ, CVR_SORT_NONE
  $rows = $v.OpenView()
  $linha = $null
  if ($rows.Next() -ne -1) {
    $val = @{}
    $col = $rows.EnumCertViewColumn()
    while ($col.Next() -ne -1) { $val[$col.GetName()] = $col.GetValue(1) }   # CV_OUT_BASE64
    $sha = ""
    if ($val["RawCertificate"]) { $sha = Get-Sha256Hex ([Convert]::FromBase64String((("" + $val["RawCertificate"]) -replace "\s", ""))) }
    $linha = New-Object PSObject -Property @{
      RequestId = $val["RequestID"]; Serial = $val["SerialNumber"]; CommonName = $val["CommonName"]
      Disposicao = $val["Request.Disposition"]; RevogadoEm = $val["Request.RevokedWhen"]; CertSha256 = $sha
    }
  }
  $linha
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

function Confirm-LeafRegistrado([string]$Nome, $Reg, $Ca, [byte[]]$CaDer) {
  # Leaf ja emitido: le o arquivo NO FORMATO REAL e confere o vinculo com o
  # registro, a CA e o banco da CA. Divergiu: excecao (nada e reemitido).
  if ("$($Reg.situacao)" -ne "emitido") { throw "leaf $Nome ficou '$($Reg.situacao)' numa rodada interrompida (arquivo $($Reg.arquivo)): conferir a CA a mao; nada reemitido" }
  $c = Read-CertArquivo ([IO.File]::ReadAllBytes("$($Reg.arquivo)"))
  $linha = Get-LinhaCa $Ca.Config $Reg.requestId
  $div = @(Test-LeafVinculado $Reg $c.Der $CaDer $linha)
  if ($div.Count -gt 0) { throw ("leaf $Nome nao confere com o registro: " + ($div -join "; ")) }
  Say ("# leaf $Nome reaproveitado (sem nova emissao): serial=" + $Reg.serial + " RequestId=" + $Reg.requestId + " formato=" + $c.Formato)
  New-Object PSObject -Property @{ Der = $c.Der; Linha = $linha }
}

function New-LeafTeste([string]$Nome, $Ca, [byte[]]$CaDer, $Est) {
  $reg = Get-Mapa $Est "leafs" $Nome
  if ($null -ne $reg) { return , (Confirm-LeafRegistrado $Nome $reg $Ca $CaDer).Der }
  $tpl = Get-CaTemplates
  if ($tpl -notcontains $script:TemplateLeaf) {
    $r = Invoke-Nativo "certutil" @("-SetCATemplates", ("+" + $script:TemplateLeaf))
    if ($r.Rc -ne 0) { throw "certutil -SetCATemplates +$($script:TemplateLeaf) falhou (rc=$($r.Rc))" }
    Start-Sleep -Seconds 5
  }
  $cn = "m100-f9b-$Nome.$($script:DominioLeaf)"
  $inf = Join-Path $script:Pasta "leaf-$Nome.inf"
  $req = Join-Path $script:Pasta "leaf-$Nome.req"
  $cer = Join-Path $script:Pasta "leaf-$Nome.cer"
  foreach ($f in @($inf, $req, $cer)) { if (Test-Path -LiteralPath $f) { throw "$f existe sem registro no estado.json: recusado (nada apagado)" } }
  # Intencao ANTES do pedido: queda entre o -submit e o registro nao vira
  # segunda emissao silenciosa no rerun.
  $reg = New-Object PSObject -Property @{ nome = $Nome; cn = $cn; situacao = "pedido"; arquivo = $cer; pedido_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
  Set-Mapa $Est "leafs" $Nome $reg; Save-Estado $Est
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
  Set-Content -Encoding ASCII -LiteralPath $inf -Value ($modelo -replace "__CN__", $cn)
  $antesReq = @(Get-ChildItem Cert:\CurrentUser\REQUEST -ErrorAction SilentlyContinue | ForEach-Object { $_.Thumbprint })
  $r = Invoke-Nativo "certreq" @("-q", "-new", $inf, $req)
  if ($r.Rc -ne 0) { throw "certreq -new falhou (rc=$($r.Rc)): $($r.Saida -join ' ')" }
  $r = Invoke-Nativo "certreq" @("-q", "-submit", "-config", $Ca.Config, "-attrib", "CertificateTemplate:$($script:TemplateLeaf)", $req, $cer)
  $rid = ($r.Saida | Where-Object { $_ -match "RequestId:\s*""?(\d+)" } | Select-Object -First 1)
  if ($rid -match "(\d+)") { $rid = $Matches[1] } else { $rid = "?" }
  if ($r.Rc -ne 0 -or -not (Test-Path -LiteralPath $cer)) { throw "certreq -submit falhou (rc=$($r.Rc), RequestId=$rid): $($r.Saida -join ' ')" }
  # Formato REAL do certfileout (Base64 por padrao), nunca bytes crus.
  $c = Read-CertArquivo ([IO.File]::ReadAllBytes($cer))
  $n = Get-CertNomes $c.Der
  # Pedido no REQUEST do usuario: apaga SO o que nasceu agora com a MESMA
  # chave publica do leaf (nada por CN).
  Get-ChildItem Cert:\CurrentUser\REQUEST -ErrorAction SilentlyContinue | Where-Object {
    ($antesReq -notcontains $_.Thumbprint) -and ((Get-CertNomes $_.RawData).Spki -eq $n.Spki)
  } | ForEach-Object { Remove-Item -Path $_.PSPath -DeleteKey }
  Set-Campo $reg "serial" $n.Serial; Set-Campo $reg "requestId" $rid; Set-Campo $reg "formato" $c.Formato
  Set-Campo $reg "sha256" (Get-Sha256Hex $c.Der); Set-Campo $reg "emissor_sha256" (Get-Sha256Hex $CaDer)
  $linha = Get-LinhaCa $Ca.Config $rid
  $div = @(Test-LeafVinculado $reg $c.Der $CaDer $linha)
  if ($div.Count -gt 0) { Save-Estado $Est; throw ("leaf $Nome emitido nao confere: " + ($div -join "; ")) }
  Set-Campo $reg "situacao" "emitido"; Set-Campo $reg "emitido_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  Save-Estado $Est
  Say ("# leaf $Nome emitido: CN=$cn serial=" + $n.Serial + " RequestId=$rid formato=" + $c.Formato)
  , $c.Der
}

function Show-LeafUrls([string]$Nome, [byte[]]$Der) {
  $u = Get-LeafUrls $Der
  Say ("# leaf $Nome CDP=[" + ($u.Cdp -join ", ") + "] OCSP=[" + ($u.Ocsp -join ", ") + "] caIssuers=[" + ($u.CaIssuers -join ", ") + "]")
  $u
}

function Test-LeafDeEmpresa([string]$Nome, [byte[]]$Der, [byte[]]$CaDer) {
  $u = Show-LeafUrls $Nome $Der
  foreach ($f in @(Get-FaltasLeafEmpresa $u $script:HostPki)) { Write-Linha FAIL ($f.Item + "-" + $Nome) $f.Msg }
  foreach ($c in @($u.Cdp | Where-Object { $_ -like "http://*" })) {
    $m = Test-UrlEmpresa $c $script:HostPki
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
  foreach ($c in @($u.CaIssuers | Where-Object { $_ -like "http://*" })) {
    $m = Test-UrlEmpresa $c $script:HostPki
    if ($m) { Write-Linha FAIL "AIA-$Nome" "$c : $m"; continue }
    try {
      $b = (Read-CertArquivo (Get-Url $c)).Der
      if ((Get-Sha256Hex $b) -eq (Get-Sha256Hex $CaDer)) {
        Write-Linha PASS "AIA-$Nome" "$c : HTTP 200, igual ao certificado da CA (sha256 $(Get-Sha256Hex $CaDer))"
      } else { Write-Linha FAIL "AIA-$Nome" "$c : conteudo difere do certificado da CA" }
    } catch { Write-Linha FAIL "AIA-$Nome" "$c : $($_.Exception.Message)" }
  }
  if (@($u.Ocsp) -contains "http://$($script:HostPki)/ocsp") { Write-Linha PASS "OCSPURL-$Nome" "AIA traz OCSP http://$($script:HostPki)/ocsp" }
}

function Test-LeafSemUrl([string]$Nome, [byte[]]$Der) {
  # Controle negativo: o leaf ANTES nao pode ter URL de cliente. Devolve $true
  # so se o controle e valido.
  $u = Show-LeafUrls $Nome $Der
  $http = @($u.Cdp + $u.CaIssuers + $u.Ocsp | Where-Object { $_ -like "http*" })
  if ($http.Count -eq 0) { Write-Linha PASS "NEG-$Nome" "leaf ANTES sem URL http em CDP/AIA/OCSP (o que o achado mediu)"; return $true }
  Write-Linha FAIL "NEG-$Nome" ("leaf ANTES ja tinha URL http: " + ($http -join ", ") + " (controle negativo invalido)")
  $false
}

function Get-DesejadasCdp { , @("6:http://$($script:HostPki)/CertEnroll/%3%8%9.crl") }
function Get-DesejadasAia {
  , @(("1:" + $script:CertEnroll + "\%3%4.crt"), "2:http://$($script:HostPki)/CertEnroll/%3%4.crt", "32:http://$($script:HostPki)/ocsp")
}

function Set-Publicacao($Ca, $Est) {
  # Devolve $true se gravou. O valor gravado e restartPendente vao para o
  # estado ANTES da escrita (o desfazer so restaura se o atual for o nosso).
  $mudou = $false
  foreach ($par in @(@("CRLPublicationURLs", $Ca.Cdp, (Get-DesejadasCdp)), @("CACertPublicationURLs", $Ca.Aia, (Get-DesejadasAia)))) {
    $nome = $par[0]; $atual = @($par[1]); $novo = Merge-PublicacaoUrls $atual $par[2]
    if (Test-ListaIgual $atual $novo) { Write-Linha PASS "REG-$nome" "ja configurado, sem escrita"; continue }
    Set-Campo $Est ($nome + "_gravado") @($novo); Set-Campo $Est "restartPendente" $true; Save-Estado $Est
    $r = Invoke-Nativo "certutil" @("-setreg", "CA\$nome", (Join-ParaCertutil $novo))
    $lido = @((Get-ItemProperty -Path $Ca.Chave -Name $nome).$nome)
    if ($r.Rc -eq 0 -and (Test-ListaIgual $lido $novo)) {
      Write-Linha PASS "REG-$nome" ("gravado e relido: " + ($lido -join " | "))
      $mudou = $true
    } else { Write-Linha FAIL "REG-$nome" ("rc=$($r.Rc); relido: " + ($lido -join " | ")) }
  }
  $mudou
}

function Get-DnTemplateOcsp {
  $cfgNc = ([ADSI]"LDAP://RootDSE").configurationNamingContext
  "CN=OCSPResponseSigning,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfgNc"
}

function Read-SddlTemplate([string]$Dn) {
  # Le a DACL; leitura vazia ou sem DACL e erro (nunca "sem ACE, pode dar").
  $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Dn")
  $de.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
  $sddl = $de.psbase.ObjectSecurity.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
  if (@(Get-AcesDacl $sddl).Count -eq 0) { throw "DACL lida sem ACE: leitura nao confiavel" }
  New-Object PSObject -Property @{ De = $de; Sddl = $sddl }
}

function Get-RegraEnroll([string]$Sid) {
  New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
    (New-Object System.Security.Principal.SecurityIdentifier($Sid)), [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
    [System.Security.AccessControl.AccessControlType]::Allow, [Guid]$script:GuidEnroll)
}

function Set-TemplateOcsp($Est) {
  $tpl = Get-CaTemplates
  if ($tpl -notcontains "OCSPResponseSigning") {
    $r = Invoke-Nativo "certutil" @("-SetCATemplates", "+OCSPResponseSigning")
    if ($r.Rc -ne 0) { Write-Linha FAIL "TPL-OCSP" "certutil -SetCATemplates +OCSPResponseSigning rc=$($r.Rc)"; return }
    Write-Linha PASS "TPL-OCSP" "OCSPResponseSigning publicado na CA (nao estava em templates_original: o desfazer tira)"
  } else { Write-Linha PASS "TPL-OCSP" "OCSPResponseSigning ja publicado na CA" }
  # ACL: a leitura TEM de dar certo antes de conceder (F-9c item 3). So Enroll.
  try {
    $dn = Get-DnTemplateOcsp
    $conta = "$env:USERDOMAIN\$env:COMPUTERNAME`$"
    $sid = (New-Object System.Security.Principal.NTAccount($conta)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $lido = Read-SddlTemplate $dn
  } catch { Write-Linha FAIL "ACL-OCSP" ("leitura da ACL do template falhou: " + $_.Exception.Message + "; NADA concedido"); return }
  $ace = Get-AceEnroll $sid
  if (@(Get-AcesDacl $lido.Sddl) -contains $ace) { Write-Linha PASS "ACL-OCSP" "$conta ja tem Enroll explicito em $dn (nada concedido)"; return }
  Set-Campo $Est "acl" (New-Object PSObject -Property @{ dn = $dn; conta = $conta; sid = $sid; ace = $ace; sddl_antes = $lido.Sddl; concedida = $false })
  Save-Estado $Est
  try {
    $lido.De.psbase.ObjectSecurity.AddAccessRule((Get-RegraEnroll $sid))
    $lido.De.psbase.CommitChanges()
    $depois = (Read-SddlTemplate $dn).Sddl
  } catch { Write-Linha FAIL "ACL-OCSP" ("concessao falhou: " + $_.Exception.Message); return }
  if (Test-DaclDiferencaUmaAce $lido.Sddl $depois $ace) {
    $Est.acl.concedida = $true; Save-Estado $Est
    Write-Linha PASS "ACL-OCSP" "so Enroll (sem AutoEnrollment) a $conta em $dn; DACL relida = anterior + 1 ACE $ace"
  } else { Write-Linha FAIL "ACL-OCSP" "DACL relida nao e a anterior + so a ACE $ace (conferir a mao; o desfazer tira so ela)" }
}

function Restart-Ca($Est) {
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
  if ($r.Rc -eq 0) {
    Write-Linha PASS "CRL-PUBLICADA" "certutil -crl rc=0"
    Set-Campo $Est "restartPendente" $false; Save-Estado $Est
  } else { Write-Linha FAIL "CRL-PUBLICADA" "certutil -crl rc=$($r.Rc) (restart fica pendente para o rerun)" }
}

function Set-ArquivoAia($Ca, [byte[]]$CaDer, $Est) {
  # %3%4.crt; %4 (sufixo de renovacao) e vazio enquanto a CA tiver um so
  # certificado. Arquivo preexistente diferente: original guardado em backup\.
  $arq = Join-Path $script:CertEnroll ($Ca.Ativa + ".crt")
  try {
    $s = Set-ArquivoPossuido $Est "aia-crt" $arq $CaDer
    Write-Linha PASS "AIA-ARQUIVO" "$arq $s (DER, sha256 $(Get-Sha256Hex $CaDer))"
  } catch { Write-Linha FAIL "AIA-ARQUIVO" $_.Exception.Message }
}

function Set-IisCertEnroll($Ca, $Est) {
  if (-not (Test-Path $script:AppCmd)) { Write-Linha FAIL "IIS" "appcmd ausente: IIS nao instalado"; return }
  $vd = "$($script:Site)/CertEnroll"
  $r = Invoke-Nativo $script:AppCmd @("list", "vdir", $vd)
  if (@($r.Saida | Where-Object { $_ -match "^VDIR" }).Count -eq 0) {
    Set-Campo $Est "vdirCriado" $vd; Save-Estado $Est
    $r = Invoke-Nativo $script:AppCmd @("add", "vdir", "/app.name:$($script:Site)/", "/path:/CertEnroll", "/physicalPath:$($script:CertEnroll)")
    if ($r.Rc -ne 0) { Write-Linha FAIL "IIS-VDIR" "appcmd add vdir rc=$($r.Rc): $($r.Saida -join ' ')"; return }
    Write-Linha PASS "IIS-VDIR" "$vd -> $($script:CertEnroll) criado"
  } else { Write-Linha PASS "IIS-VDIR" ("ja existe: " + ($r.Saida -join " ")) }
  # So leitura: a regra de entrada da porta 80 que o IIS instala.
  $fw = Get-NetFirewallRule -Name "IIS-WebServerRole-HTTP-In-TCP" -ErrorAction SilentlyContinue
  if ($fw -and "$($fw.Enabled)" -eq "True") { Write-Linha PASS "FW-80" "regra IIS-WebServerRole-HTTP-In-TCP habilitada" }
  else { Write-Linha NAO_MEDIDO "FW-80" "regra IIS-WebServerRole-HTTP-In-TCP ausente ou desligada: o lin-app01 pode nao alcancar a porta 80 (a sonda mede)" }
  # CRL delta tem "+" no nome e o filtro do IIS recusa "+" sem
  # allowDoubleEscaping. Sem delta nao ha necessidade: nada e relaxado.
  if ($Ca.DeltaUnits -le 0) { Write-Linha PASS "IIS-ESCAPE" "CRLDeltaPeriodUnits=0 (sem CRL delta): allowDoubleEscaping nao e necessario, nada alterado"; return }
  $r = Invoke-Nativo $script:AppCmd @("list", "config", $vd, "-section:system.webServer/security/requestFiltering")
  if ($r.Rc -ne 0) { Write-Linha FAIL "IIS-ESCAPE" "leitura do requestFiltering de $vd rc=$($r.Rc): nada alterado"; return }
  if (($r.Saida -join " ") -match 'allowDoubleEscaping="true"') { Write-Linha PASS "IIS-ESCAPE" "allowDoubleEscaping ja true em $vd (nada alterado)"; return }
  Set-Campo $Est "doubleEscaping" (New-Object PSObject -Property @{ vdir = $vd; anterior = "false" }); Save-Estado $Est
  $r = Invoke-Nativo $script:AppCmd @("set", "config", $vd, "-section:system.webServer/security/requestFiltering", "/allowDoubleEscaping:true", "/commit:apphost")
  if ($r.Rc -ne 0) { Write-Linha FAIL "IIS-ESCAPE" "appcmd set config rc=$($r.Rc)"; return }
  Write-Linha PASS "IIS-ESCAPE" "CRL delta ligada (CRLDeltaPeriodUnits=$($Ca.DeltaUnits)): so o atributo allowDoubleEscaping=true, so em $vd (o desfazer volta o atributo para false, sem limpar a secao)"
}

function Get-OcspConfigDaCa($Adm, [byte[]]$CaDer) {
  $alvo = Get-Sha256Hex $CaDer
  foreach ($c in $Adm.OCSPCAConfigurationCollection) {
    try { if ((Get-Sha256Hex ([byte[]]$c.CACertificate)) -eq $alvo) { return $c } } catch { }
  }
  $null
}

function Add-OcspAssinaturaDona($Est, [string]$Thumb) {
  # Certificado de assinatura da configuracao QUE ESTE SCRIPT CRIOU e que nao
  # estava no LocalMachine\My do backup: dono individual registrado.
  if (-not $Est.ocspConfigCriada) { return }
  $t = $Thumb.ToUpperInvariant()
  if (@($Est.my_original) -contains $t) { return }
  if (@($Est.ocspAssinaturas) -notcontains $t) { Set-Campo $Est "ocspAssinaturas" (@(@($Est.ocspAssinaturas) + $t | Where-Object { $_ })); Save-Estado $Est }
}

function Set-OnlineResponder($Ca, [byte[]]$CaDer, [string]$BaseCrl, [string]$DeltaCrl, $Est) {
  $r = Invoke-Nativo $script:AppCmd @("list", "app", "$($script:Site)/ocsp")
  if (@($r.Saida | Where-Object { $_ -match "^APP" }).Count -eq 0) {
    Set-Campo $Est "onlineResponderInstalado" $true; Save-Estado $Est
    Import-Module ADCSDeployment
    try {
      Install-AdcsOnlineResponder -Force | Out-Null
      Write-Linha PASS "OCSP-FUNCAO" "Install-AdcsOnlineResponder concluido"
    } catch { Write-Linha FAIL "OCSP-FUNCAO" ("Install-AdcsOnlineResponder: " + $_.Exception.Message); return }
  } else { Write-Linha PASS "OCSP-FUNCAO" "Online Responder ja configurado (app $($script:Site)/ocsp existe)" }

  $adm = New-Object -ComObject CertAdm.OCSPAdmin
  $adm.GetConfiguration($env:COMPUTERNAME, $true)
  $cfg = Get-OcspConfigDaCa $adm $CaDer
  if ($null -eq $cfg) {
    $nome = "m100-f9b " + $Ca.Nome
    Set-Campo $Est "ocspConfig" $nome; Set-Campo $Est "ocspConfigCriada" $true; Save-Estado $Est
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
    Write-Linha PASS "OCSP-CONFIG" "configuracao '$nome' criada: base=$BaseCrl delta=$DeltaCrl refresh=$($script:OcspRefreshMs) ms flags=0x$('{0:X}' -f $script:OcspSigningFlags)"
    Restart-Service -Name OCSPSvc -Force
  } else { Write-Linha PASS "OCSP-CONFIG" "ja existe configuracao para esta CA: '$($cfg.Identifier)' (nao alterada, sem restart)" }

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
        Add-OcspAssinaturaDona $Est $x.Thumbprint
        Write-Linha PASS "OCSP-ASSINA" ("certificado de assinatura " + $x.Subject + " serial " + (Format-Serial $x.SerialNumber) + " thumbprint " + $x.Thumbprint + " ate " + $x.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
        $ok = $true; break
      }
    }
    Start-Sleep -Seconds 10
  }
  if (-not $ok) { Write-Linha FAIL "OCSP-ASSINA" "sem certificado de assinatura valido em $EsperaOcspSegundos s ($ultimo)" }
}

function Test-VerifyUrlFetch([string]$Nome, [string]$Arquivo, [string]$Esperado) {
  # certutil -verify -urlfetch: busca CDP, AIA e OCSP como um cliente Windows.
  # Nao limpa cache de URL do usuario nem grava chain\* (F-9c item 3).
  $r = Invoke-Nativo "certutil" @("-verify", "-urlfetch", $Arquivo)
  $r.Saida | Where-Object { $_ -match 'Verified "|Failed "|OCSP|CRL|revoked|REVOKED|CRYPT_E|CERT_TRUST_IS_REVOKED|Leaf certificate' } |
    Select-Object -First 40 | ForEach-Object { Say ("#   " + $_.Trim()) }
  $v = Get-VeredictoWindows $r.Rc $r.Saida $Esperado
  if ($v.Ocsp) { Write-Linha PASS "WIN-OCSP-$Nome" "certutil -urlfetch verificou a resposta OCSP" }
  else { Write-Linha NAO_MEDIDO "WIN-OCSP-$Nome" "certutil -urlfetch sem 'Verified ""OCSP' (busca do OCSP nao confirmada)" }
  if ($v.Crl) { Write-Linha PASS "WIN-CRL-$Nome" "certutil -urlfetch verificou a CRL base" }
  else { Write-Linha NAO_MEDIDO "WIN-CRL-$Nome" "certutil -urlfetch sem 'Verified ""Base CRL'" }
  Write-Linha $v.Estado "WIN-REVOG-$Nome" $v.Detalhe
}

function Test-CrlHttp([string]$Nome, [byte[]]$Der, [string]$Esperado) {
  # Le a CRL pela URL do proprio leaf, como cliente, e procura o serial.
  $u = Get-LeafUrls $Der
  $serial = (Get-CertNomes $Der).Serial
  $urls = @($u.Cdp | Where-Object { $_ -like "http://*" })
  if ($urls.Count -eq 0) { Write-Linha FAIL "CRL-$Nome" "leaf sem CDP http: estado de revogacao nao observavel"; return }
  foreach ($c in $urls) {
    try {
      $seriais = Get-CrlSeriais (Get-Url $c)
      $obs = $(if ($seriais -contains $serial) { "revoked" } else { "good" })
      if ($obs -eq $Esperado) { Write-Linha PASS "CRL-$Nome" "$c : serial $serial -> $obs ($($seriais.Count) seriais na CRL)" }
      else { Write-Linha FAIL "CRL-$Nome" "$c : serial $serial -> $obs, esperado $Esperado" }
    } catch { Write-Linha FAIL "CRL-$Nome" "$c : $($_.Exception.Message)" }
  }
}

function Publish-ParaSonda([string]$Nome, [byte[]]$Der, [byte[]]$CaDer, $Est) {
  # Leaf e CA (publicos) para a sonda do lin-app01 baixar. Extensao .cer: o
  # IIS ja serve .cer; .pem daria 404.3 (MIME nao registrado). Pasta e
  # arquivos com dono registrado; pasta alheia e recusada.
  try {
    [void](New-DirPossuido $Est "sonda" $script:DirSonda)
    foreach ($par in @(@("sonda-leaf-$Nome", "leaf-$Nome-pem.cer", $Der), @("sonda-ca", "ca-pem.cer", $CaDer))) {
      $s = Set-ArquivoPossuido $Est $par[0] (Join-Path $script:DirSonda $par[1]) ([Text.Encoding]::ASCII.GetBytes((ConvertTo-Pem $par[2])))
      Say ("# sonda: " + $par[1] + " " + $s)
    }
  } catch { Write-Linha FAIL "SONDA-ARQ" $_.Exception.Message; return }
  Say "# para a sonda (lin-app01): http://$($script:HostPki)/CertEnroll/m100-f9b/leaf-$Nome-pem.cer e http://$($script:HostPki)/CertEnroll/m100-f9b/ca-pem.cer"
  Say "# confira a ancora: sha256 da CA = $(Get-Sha256Hex $CaDer)"
}

function New-EstadoOriginal($F) {
  # Estado original, so na primeira vez e ANTES de qualquer escrita na CA.
  if (-not (Test-Path -LiteralPath $script:Pasta)) { New-Item -ItemType Directory -Path $script:Pasta | Out-Null }
  $reg = Join-Path $script:Pasta "backup-ca-config.reg"
  $r = Invoke-Nativo "reg" @("export", ($F.Ca.Chave -replace "^HKLM:", "HKLM"), $reg, "/y")
  if ($r.Rc -ne 0) { Write-Linha FAIL "BACKUP" "reg export rc=$($r.Rc)"; return $null }
  $ocspOrig = @(); $ocspLido = $true
  try {
    $adm = New-Object -ComObject CertAdm.OCSPAdmin
    $adm.GetConfiguration($env:COMPUTERNAME, $true)
    foreach ($c in $adm.OCSPCAConfigurationCollection) { $ocspOrig += "$($c.Identifier)" }
  } catch { $ocspLido = $false }
  $appOcsp = $false
  if (Test-Path $script:AppCmd) { $appOcsp = @((Invoke-Nativo $script:AppCmd @("list", "app", "$($script:Site)/ocsp")).Saida | Where-Object { $_ -match "^APP" }).Count -gt 0 }
  $est = New-Object PSObject -Property @{
    versao = $script:Versao; host = $env:COMPUTERNAME; criado_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    ca = $F.CaConfig; ca_sha256 = $F.CaSha256; templateLeaf = $script:TemplateLeaf
    CRLPublicationURLs_original = @($F.Ca.Cdp); CACertPublicationURLs_original = @($F.Ca.Aia)
    templates_original = @(Get-CaTemplates); backupReg = $reg
    my_original = @(Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { $_.Thumbprint.ToUpperInvariant() })
    ocsp_configs_original = $ocspOrig; ocsp_configs_lidas = $ocspLido; ocsp_app_original = $appOcsp
    restartPendente = $false; ocspAssinaturas = @()
  }
  Save-Estado $est
  Write-Linha PASS "BACKUP" "estado original em $($script:ArqEstado) e $reg"
  $est
}

# ---------------------------------------------------------------------------
# Acoes
# ---------------------------------------------------------------------------

function Invoke-Estado {
  $f = Get-FatosDoLab
  Say ("# CA ativa=" + $f.Ca.Ativa + " config=" + $f.CaConfig + " CAType=" + $f.CaTipo + " CRLDeltaPeriodUnits=" + $f.Ca.DeltaUnits + " sha256=" + $f.CaSha256)
  Say ("# CRLPublicationURLs: " + ($f.Ca.Cdp -join " | "))
  Say ("# CACertPublicationURLs: " + ($f.Ca.Aia -join " | "))
  foreach ($x in @(Test-FatosDoLab $f)) { Say ("# trava (informativo): " + $x) }
  if ($null -eq $f.Estado) { Say "# estado.json ausente: este script nunca mudou esta CA" }
  else { Say "# estado.json:"; Say ($f.Estado | ConvertTo-Json -Depth 8) }
}

function Invoke-Publicar {
  $f = Assert-AlvoDoLab
  $ca = $f.Ca; $caDer = $f.CaDer
  $est = $f.Estado
  if ($null -eq $est) { $est = New-EstadoOriginal $f; if ($null -eq $est) { return } }
  else { Write-Linha PASS "BACKUP" "estado.json de $($est.criado_utc) mantido (rerun)" }

  # Controle negativo ANTES de alterar a CA. Invalido: PARA aqui.
  try { $derAntes = New-LeafTeste "antes" $ca $caDer $est } catch { Write-Linha FAIL "NEG-antes" ($_.Exception.Message + "; CA NAO alterada"); return }
  if (-not (Test-LeafSemUrl "antes" $derAntes)) { Say "# controle negativo invalido: parando ANTES de alterar a CA"; return }

  $mudou = Set-Publicacao $ca $est
  if ($script:Falhas -gt 0) { return }
  Set-TemplateOcsp $est
  if (Test-PrecisaReiniciar $mudou $est) { Restart-Ca $est }
  else { Write-Linha PASS "CERTSVC" "registro sem mudanca e sem restart pendente: CertSvc NAO reiniciado" }
  Set-ArquivoAia $ca $caDer $est
  Set-IisCertEnroll $ca $est
  if ($script:Falhas -gt 0) { Say "# parando: falha antes do leaf DEPOIS"; return }
  $derDepois = New-LeafTeste "depois" $ca $caDer $est
  Test-LeafDeEmpresa "depois" $derDepois $caDer
  Publish-ParaSonda "antes" $derAntes $caDer $est
  Publish-ParaSonda "depois" $derDepois $caDer $est

  $u = Get-LeafUrls $derDepois
  $base = @($u.Cdp | Where-Object { $_ -like "http://*" } | Select-Object -First 1)
  if ($base.Count -eq 0) { Write-Linha FAIL "OCSP-CONFIG" "sem CDP http no leaf DEPOIS: nao ha CRL para o responder"; return }
  $delta = ""
  if ($ca.DeltaUnits -gt 0) {
    try {
      $crlBase = Get-Url $base[0]
      $fresh = Find-DerExtensao $crlBase $script:OidFreshest
      if ($null -ne $fresh) { $delta = @(Get-DerUris $fresh | Where-Object { $_ -like "http*" } | Select-Object -First 1) -join "" }
    } catch { Write-Linha FAIL "CRL-DELTA" ("leitura da CRL base para achar a delta: " + $_.Exception.Message) }
    if ($delta) { Say "# CRL base aponta delta (Freshest CRL): $delta" }
    else { Write-Linha NAO_MEDIDO "CRL-DELTA" "CRLDeltaPeriodUnits=$($ca.DeltaUnits) mas a CRL base nao traz Freshest CRL http" }
  }
  Set-OnlineResponder $ca $caDer $base[0] $delta $est
  Test-VerifyUrlFetch "depois" "$((Get-Mapa $est 'leafs' 'depois').arquivo)" "good"
}

function Invoke-EmitirTeste {
  $f = Assert-AlvoDoLab
  $est = $f.Estado
  if ($null -eq $est) { Say "uso: rode -Acao Publicar antes"; exit 2 }
  $der = New-LeafTeste "revogar" $f.Ca $f.CaDer $est
  Test-LeafDeEmpresa "revogar" $der $f.CaDer
  Test-CrlHttp "revogar" $der "good"
  # Sem certutil -verify aqui: nao aquecer o cache do cliente Windows com o
  # "good" deste serial. O good antes da revogacao vem da sonda do lin-app01
  # (CRL e OCSP, sem cache); o cliente Windows mede depois da revogacao.
  Publish-ParaSonda "revogar" $der $f.CaDer $est
}

function Invoke-Revogar {
  $f = Assert-AlvoDoLab
  $est = $f.Estado
  if ($null -eq $est) { Say "uso: rode -Acao Publicar e -Acao EmitirTeste antes"; exit 2 }
  $reg = Get-Mapa $est "leafs" "revogar"
  if ($null -eq $reg) { Say "uso: rode -Acao EmitirTeste antes"; exit 2 }
  $ca = $f.Ca
  try { $conf = Confirm-LeafRegistrado "revogar" $reg $ca $f.CaDer } catch { Write-Linha FAIL "REVOGA" $_.Exception.Message; return }
  $der = $conf.Der
  switch (Get-AcaoRevogar $conf.Linha) {
    "ja-revogado" {
      if (-not $reg.revogado_utc) { Set-Campo $reg "revogado_utc" ("banco da CA: " + $conf.Linha.RevogadoEm); Save-Estado $est }
      Write-Linha PASS "REVOGA" "serial $($reg.serial) ja revogado no banco da CA (Disposition=21): sem novo -revoke"
    }
    "revogar" {
      Set-Campo $reg "revogacao_pedida_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
      $r = Invoke-Nativo "certutil" @("-config", $ca.Config, "-revoke", $reg.serial, "1")
      $l2 = Get-LinhaCa $ca.Config $reg.requestId
      if ($r.Rc -ne 0 -or (Get-AcaoRevogar $l2) -ne "ja-revogado") { Write-Linha FAIL "REVOGA" "certutil -revoke $($reg.serial) rc=$($r.Rc); Disposition relida=$($l2.Disposicao)"; return }
      Set-Campo $reg "revogado_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
      Write-Linha PASS "REVOGA" "serial $($reg.serial) revogado (motivo 1, keyCompromise); banco da CA relido: Disposition=21"
    }
    default { Write-Linha FAIL "REVOGA" "banco da CA: RequestId $($reg.requestId) Disposition=$($conf.Linha.Disposicao) (nem emitido nem revogado): nada feito"; return }
  }
  if (-not $reg.crl_pos_revogacao_utc) {
    $r = Invoke-Nativo "certutil" @("-crl")
    if ($r.Rc -ne 0) { Write-Linha FAIL "CRL-PUBLICADA" "certutil -crl rc=$($r.Rc) (o rerun publica de novo)"; return }
    Set-Campo $reg "crl_pos_revogacao_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
    Write-Linha PASS "CRL-PUBLICADA" "certutil -crl rc=0"
  } else { Write-Linha PASS "CRL-PUBLICADA" "CRL ja publicada depois da revogacao em $($reg.crl_pos_revogacao_utc) (sem nova publicacao)" }
  Test-CrlHttp "revogado" $der "revoked"
  # O responder rele a CRL a cada RefreshTimeOut (1 min): espera com folga.
  $espera = [int]($script:OcspRefreshMs / 1000) + 30
  Say "# esperando $espera s para o Online Responder reler a CRL"
  Start-Sleep -Seconds $espera
  Test-VerifyUrlFetch "revogado" "$($reg.arquivo)" "revoked"
  Say "# agora, no lin-app01: sonda-pki.sh --exigir crl,ocsp ... --esperado revoked (APLICAR-F9B.md, passo 5)"
}

# Dot-source (teste offline e desfazer) carrega so as funcoes.
if ($MyInvocation.InvocationName -eq ".") { return }

Say ("# adcs-empresa-v2 acao=$Acao host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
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
Say ("# fim adcs-empresa-v2 acao=$Acao falhas=" + $script:Falhas + " nao_medido=" + $script:NaoMedido)
if ($script:Falhas -gt 0) { exit 1 }
if ($script:NaoMedido -gt 0) { exit 3 }
exit 0
