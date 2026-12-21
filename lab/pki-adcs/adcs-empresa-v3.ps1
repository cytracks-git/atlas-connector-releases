# adcs-empresa-v3.ps1 - Missao 100, F-9g (t_b1cfc2d9). ESCOPO MINIMO.
# ESCREVE SO na configuracao da CA do LAB (registro CA\ via certutil -setreg)
# e em arquivos .crl/.crt da pasta canonica que o vdir CertEnroll JA serve.
#
# Por que v3: o gate CISO F-9e (t_498a8d6d, parecer 16170) deu NO-GO no v2.
# Decisao do orquestrador: reduzir o escopo, nao remendar. O v3 SO faz:
#  (a) CA\CRLPublicationURLs e CA\CACertPublicationURLs ganham UMA entrada
#      http cada (CDP e AIA em http://dc01.delinea.lab/CertEnroll/); as
#      entradas existentes ficam, na mesma ordem;
#  (b) CA\CRLDeltaPeriodUnits = 0 (CRL delta desligada). A URL do CDP nao
#      usa %9, entao nenhum nome publicado tem '+': nao ha double-escape e o
#      filtro do IIS (requestFiltering) nao e lido nem alterado;
#  (c) restart do CertSvc SO se um desses valores mudou (ou ficou pendente
#      de uma rodada interrompida); certutil -crl;
#  (d) .crl e .crt na pasta canonica %SystemRoot%\System32\CertSrv\CertEnroll,
#      SO se o vdir "Default Web Site/CertEnroll" ja existe e aponta para ela.
#      Vdir ausente ou em outro caminho: RECUSA antes de mutar (nao cria vdir);
#  (e) leaf de teste (template WebServer JA publicado) com CDP/AIA conferidos
#      no proprio certificado; revogacao e CRL por HTTP com o MESMO serial;
#  (f) rollback (adcs-empresa-desfazer-v3.ps1): restaura o valor original de
#      cada um dos tres valores que ESTE script mudou, se o atual ainda e o
#      gravado por ele; apaga so arquivo que ele criou e que nao mudou.
#
# NAO FAZ (proibido pelo card): escrever no AD (Configuration, template, ACL),
# publicar ou retirar template da CA, instalar ou remover funcao (Online
# Responder fica NAO CONFIGURADO: OCSP fora deste escopo, decisao do H1),
# -DeleteKey, cache de URL ou chain\*, requestFiltering, criar vdir.
# A chave do leaf de teste nasce em memoria (efemera) e nunca vai para um
# repositorio de chaves: nao ha chave para apagar depois.
#
# Antes de QUALQUER escrita (RECUSADO, rc=2): host DC01 no dominio
# delinea.lab, CA "Delinea Lab Issuing CA" Enterprise Root autoassinada com
# um so certificado, sha256 igual ao -CaSha256, estado.json coerente, nenhuma
# pasta de estado do v1/v2, listas de publicacao validas (http SO a nossa
# entrada exata em dc01.delinea.lab), CRLDeltaPeriodUnits legivel, nomes
# publicados sem '+' nem '%', vdir CertEnroll canonico.
#
# Acoes (-Acao): Estado (so le) | Publicar (a-d) | EmitirTeste (e, antes) |
# Revogar (e, depois).
# Saida: linhas "PASS|FAIL|NAO_MEDIDO ITEM detalhe". rc: 0 so PASS; 1 algum
# FAIL; 2 uso, pre-condicao ou RECUSADO (nada escrito); 3 sem FAIL, com
# NAO_MEDIDO. Nenhum segredo entra nem sai: so certificados, CRL e URLs.
#
# Uso, no DC01, PowerShell como administrador:
#   powershell -ExecutionPolicy Bypass -File .\adcs-empresa-v3.ps1 -Acao Publicar -CaSha256 <sha256 da CA do passo 1>
param(
  [ValidateSet("Estado", "Publicar", "EmitirTeste", "Revogar")]
  [string]$Acao = "Estado",
  [string]$CaSha256 = ""
)

$ErrorActionPreference = "Stop"
$script:Falhas = 0
$script:NaoMedido = 0
$script:Versao = "f9g-v3"
# Alvo UNICO. Constantes: nenhum parametro aponta outro alvo.
$script:LabComputador = "DC01"
$script:LabDominio = "delinea.lab"
$script:LabCa = "Delinea Lab Issuing CA"
$script:LabCaTipo = 0                       # ENUM_ENTERPRISE_ROOTCA
$script:HostPki = "dc01.delinea.lab"
$script:TemplateLeaf = "WebServer"
$script:Pasta = Join-Path $env:ProgramData "atlas-m100-f9g"
$script:ArqEstado = Join-Path $script:Pasta "estado.json"
# Pastas de estado do v1/v2 (NO-GO): se existirem, alguem rodou o v2; recusa.
$script:PastasAntigas = @((Join-Path $env:ProgramData "atlas-m100-f9b"))
$script:CertEnroll = Join-Path $env:SystemRoot "System32\CertSrv\CertEnroll"
$script:AppCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"
$script:VdirId = "Default Web Site/CertEnroll"
# Entradas desejadas. Flag 2: CDP (CRLPublicationURLs) e caIssuers
# (CACertPublicationURLs) entram no certificado emitido. Sem flag 4 (Freshest
# CRL) e sem %9: com delta desligada nao ha nome com '+'. %3 = nome da CA
# sanitizado, %8 = sufixo do nome da CRL, %1 = nome DNS do servidor, %4 =
# sufixo do certificado da CA (vazios com um so certificado, conferido na trava).
$script:EntradaCdp = "2:http://dc01.delinea.lab/CertEnroll/%3%8.crl"
$script:EntradaAia = "2:http://dc01.delinea.lab/CertEnroll/%1_%3%4.crt"
# Request.Disposition no banco da CA (certsrv.h): 20 emitido, 21 revogado.
$script:DispEmitido = 20
$script:DispRevogado = 21
$script:OidCdp = "551D1F"              # 2.5.29.31 CRL Distribution Points
$script:OidAia = "2B06010505070101"    # 1.3.6.1.5.5.7.1.1 Authority Info Access
$script:OidOcsp = "2B06010505073001"   # 1.3.6.1.5.5.7.48.1 id-ad-ocsp
$script:OidCaIssuers = "2B06010505073002" # 1.3.6.1.5.5.7.48.2 id-ad-caIssuers
$script:OidFreshest = "551D2E"         # 2.5.29.46 Freshest CRL (delta)
$script:OidSki = "551D0E"              # 2.5.29.14 Subject Key Identifier
$script:OidAki = "551D23"              # 2.5.29.35 Authority Key Identifier

# ---------------------------------------------------------------------------
# Funcoes puras (sem efeito no host). O teste offline as carrega com
# dot-source: testar-adcs-empresa-v3.ps1.
# ---------------------------------------------------------------------------

function Get-Recusa([string]$Msg) { "RECUSADO: " + $Msg }

function Test-ListaIgual([string[]]$A, [string[]]$B) {
  $a1 = @($A); $b1 = @($B)
  if ($a1.Count -ne $b1.Count) { return $false }
  for ($i = 0; $i -lt $a1.Count; $i++) { if ($a1[$i] -cne $b1[$i]) { return $false } }
  $true
}

function Test-ListaPlana($Lista) {
  # Lista plana = todo item e texto. O v2 gravou [[...]] (lista de lista) e o
  # rollback leu a lista inteira como um item so (parecer 16170).
  foreach ($x in @($Lista)) { if ($x -isnot [string]) { return $false } }
  $true
}

function Split-Entrada([string]$Entrada) {
  # "65:C:\x\%3.crl" -> Flags 65, Local "C:\x\%3.crl". Sem flags: excecao.
  if ($Entrada -notmatch "^(\d{1,4}):(.+)$") { throw "entrada de publicacao sem flags: '$Entrada'" }
  New-Object PSObject -Property @{ Flags = [int]$Matches[1]; Local = $Matches[2] }
}

function Test-Publicacao([string[]]$Atual, [string]$Desejada) {
  # Valida a lista ANTES de configurar. Devolve divergencias (vazio = ok).
  # So aceita http/https se for EXATAMENTE a nossa entrada: qualquer outra URL
  # web (outro host, outras flags, outro caminho) e estado ambiguo ou destino
  # fora do lab, e o script recusa em vez de misturar.
  $d = New-Object System.Collections.ArrayList
  $nossas = 0
  foreach ($e in @($Atual)) {
    if ([string]::IsNullOrEmpty($e)) { [void]$d.Add("entrada vazia na lista"); continue }
    if ($e.Contains('\n') -or $e.Contains('"')) { [void]$d.Add("entrada nao representavel no certutil -setreg: '$e'"); continue }
    try { $p = Split-Entrada $e } catch { [void]$d.Add($_.Exception.Message); continue }
    if ($e -ceq $Desejada) { $nossas++; continue }
    if ($p.Local -match "^\s*https?://") { [void]$d.Add("URL web que nao e a deste script: '$e'") }
  }
  if ($nossas -gt 1) { [void]$d.Add("entrada '$Desejada' repetida ($nossas vezes)") }
  # Sem virgula: quem chama embrulha em @().
  $d.ToArray()
}

function Get-ListaAlvo([string[]]$Atual, [string]$Desejada) {
  # Mantem tudo, na ordem; acrescenta a desejada se faltar. Idempotente.
  $r = New-Object System.Collections.Generic.List[string]
  foreach ($e in @($Atual)) { $r.Add($e) }
  if (-not $r.Contains($Desejada)) { $r.Add($Desejada) }
  , $r.ToArray()
}

function Join-ParaCertutil([string[]]$Entradas) {
  # certutil -setreg separa REG_MULTI_SZ pelo texto literal \n. Lista vazia
  # ou entrada com \n ou aspas nao e representavel: recusa.
  if (@($Entradas).Count -eq 0) { throw "lista vazia nao e representavel no certutil -setreg" }
  foreach ($e in $Entradas) {
    if ([string]::IsNullOrEmpty($e) -or $e.Contains('\n') -or $e.Contains('"')) { throw "entrada nao representavel no certutil -setreg: '$e'" }
  }
  [string]::Join('\n', $Entradas)
}

function Test-Delta([string]$Valor) {
  # CRLDeltaPeriodUnits tem de ser um inteiro >= 0 legivel; senao, ambiguo.
  $n = 0
  if ([string]::IsNullOrEmpty($Valor) -or -not [int]::TryParse($Valor, [ref]$n) -or $n -lt 0) { return "CRLDeltaPeriodUnits ilegivel: '$Valor'" }
  ""
}

function Test-NomePublicado([string]$Nome) {
  # '+' exige allowDoubleEscaping no IIS; '%' vira escape duplo. Nenhum dos
  # dois e aceito: o v3 nao relaxa o filtro.
  if ([string]::IsNullOrEmpty($Nome)) { return "nome vazio" }
  if ($Nome.IndexOfAny([char[]]@('+', '%', '/', '\', '?', '#')) -ge 0) { return "nome '$Nome' com caractere que o IIS filtra ou que muda o caminho" }
  ""
}

function Get-NomesPublicados($Ca) {
  # Nomes que a CA gera para %3%8.crl e %1_%3%4.crt com UM certificado de CA
  # (sufixos %8 e %4 vazios; a trava exige um so certificado).
  New-Object PSObject -Property @{ Crl = ($Ca.Ativa + ".crl"); Crt = ($Ca.Servidor + "_" + $Ca.Ativa + ".crt") }
}

function Get-UrlPublicada([string]$Nome) { "http://" + $script:HostPki + "/CertEnroll/" + [Uri]::EscapeDataString($Nome) }

function Test-VdirCanonico($Rc, [string[]]$Saida, [string]$Canonico) {
  # Saida de: appcmd list vdir "Default Web Site/CertEnroll" /text:physicalPath
  # Uma linha, caminho igual ao canonico (variavel de ambiente expandida,
  # sem barra final, sem diferenca de caixa). Outra coisa: recusa.
  $l = @($Saida | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { "$_".Trim() })
  if ($null -eq $Rc -or [int]$Rc -ne 0) { return "vdir $($script:VdirId) ausente ou ilegivel (appcmd rc=$Rc): nada criado" }
  if ($l.Count -ne 1) { return "vdir $($script:VdirId): esperado 1 caminho, lido $($l.Count): nada criado" }
  $p = [Environment]::ExpandEnvironmentVariables($l[0]).TrimEnd("\")
  $c = [Environment]::ExpandEnvironmentVariables($Canonico).TrimEnd("\")
  if ($p -ine $c) { return "vdir $($script:VdirId) aponta para '$($l[0])', esperado '$Canonico': nada criado" }
  ""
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
  # Sem virgula: quem chama embrulha em @() (lista de lista vira um item so).
  $uris.ToArray()
}

function Get-LeafUrls([byte[]]$Der) {
  # Le do PROPRIO certificado (DER) as URIs de CDP, OCSP e caIssuers.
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

function Format-Serial([string]$Hex) {
  $h = ($Hex -replace "[^0-9A-Fa-f]", "").ToUpperInvariant().TrimStart("0")
  if ($h -eq "") { "0" } else { $h }
}

function Get-Sha256Hex([byte[]]$B) {
  ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($B))) -replace "-", ":"
}

function Format-Sha([string]$S) { ($S -replace "[^0-9A-Fa-f]", "").ToUpperInvariant() }

function Read-DerArquivo([byte[]]$B, [string]$Rotulo) {
  # DER, PEM (-----BEGIN <Rotulo>-----) ou Base64 sem cabecalho -> DER de um
  # SEQUENCE unico. O certreq grava Base64 por padrao; certutil -ca.cert, DER.
  if ($null -eq $B -or $B.Length -lt 4) { throw "${Rotulo}: arquivo vazio ou curto" }
  $formato = ""; $der = $null
  if ($B[0] -eq 0x30) {
    $der = $B; $formato = "DER"
  } else {
    $txt = [Text.Encoding]::ASCII.GetString($B)
    $ini = "-----BEGIN $Rotulo-----"; $fim = "-----END $Rotulo-----"
    $i = $txt.IndexOf($ini)
    if ($i -ge 0) {
      $j = $txt.IndexOf($fim, $i)
      if ($j -lt 0) { throw "${Rotulo}: PEM sem END" }
      if ($txt.IndexOf($ini, $j) -ge 0) { throw "${Rotulo}: arquivo com mais de um objeto" }
      $corpo = $txt.Substring($i + $ini.Length, $j - $i - $ini.Length); $formato = "PEM"
    } else { $corpo = $txt; $formato = "BASE64" }
    $limpo = $corpo -replace "\s", ""
    if ($limpo -notmatch "^[A-Za-z0-9+/]+={0,2}$") { throw "${Rotulo}: nem DER nem Base64 ($formato)" }
    $der = [Convert]::FromBase64String($limpo)
  }
  $t = Read-DerTlv $der 0
  if ($t.Tag -ne 0x30 -or $t.Fim -ne $der.Length) { throw "${Rotulo}: DER nao e um SEQUENCE unico ($formato)" }
  New-Object PSObject -Property @{ Der = $der; Formato = $formato }
}

function Get-CertNomes([byte[]]$Der) {
  # Serial, emissor e sujeito (bytes do Name), SPKI, SKI e AKI (keyIdentifier).
  $c = Read-DerTlv $Der 0
  $tbs = (Get-DerFilhos $Der $c.Ini $c.Fim)[0]
  $f = Get-DerFilhos $Der $tbs.Ini $tbs.Fim
  $k = 0
  if ($f[0].Tag -eq 0xA0) { $k = 1 }
  if ($f[$k].Tag -ne 0x02) { throw "DER: TBSCertificate sem serial INTEGER" }
  $ski = ""; $aki = ""
  $e = Find-DerExtensao $Der $script:OidSki
  if ($null -ne $e) { $t = Read-DerTlv $e 0; $ski = ConvertTo-HexDer (Get-DerBytes $e $t) }
  $aki = Get-AkiDe $Der
  New-Object PSObject -Property @{
    Serial = (Format-Serial (ConvertTo-HexDer (Get-DerBytes $Der $f[$k])))
    Emissor = (ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 2]))
    Sujeito = (ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 4]))
    Spki = (ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 5]))
    Ski = $ski; Aki = $aki
  }
}

function Get-AkiDe([byte[]]$Der) {
  $e = Find-DerExtensao $Der $script:OidAki
  if ($null -eq $e) { return "" }
  $s = Read-DerTlv $e 0
  foreach ($x in (Get-DerFilhos $e $s.Ini $s.Fim)) { if ($x.Tag -eq 0x80) { return (ConvertTo-HexDer (Get-DerBytes $e $x)) } }
  ""
}

function Get-CsrSpki([byte[]]$Der) {
  # CertificationRequest { CertificationRequestInfo { version, subject, SPKI, [0] } ... }
  $o = Read-DerTlv $Der 0
  $info = (Get-DerFilhos $Der $o.Ini $o.Fim)[0]
  $f = Get-DerFilhos $Der $info.Ini $info.Fim
  if ($f.Count -lt 3 -or $f[0].Tag -ne 0x02 -or $f[2].Tag -ne 0x30) { throw "DER: pedido PKCS#10 malformado" }
  ConvertTo-HexDer (Get-DerBytes $Der $f[2])
}

function Get-CrlInfo([byte[]]$Der) {
  # Emissor, AKI, seriais revogados e se ha Freshest CRL (delta).
  $cl = Read-DerTlv $Der 0
  $tbs = (Get-DerFilhos $Der $cl.Ini $cl.Fim)[0]
  $f = Get-DerFilhos $Der $tbs.Ini $tbs.Fim
  $k = 0
  if ($f[0].Tag -eq 0x02) { $k = 1 }                 # version v2
  $emissor = ConvertTo-HexDer (Get-DerBytes $Der $f[$k + 1])
  $passouTempo = $false
  $seriais = New-Object System.Collections.ArrayList
  foreach ($c in $f) {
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
  New-Object PSObject -Property @{
    Emissor = $emissor; Aki = (Get-AkiDe $Der); Seriais = $seriais.ToArray()
    TemDelta = ($null -ne (Find-DerExtensao $Der $script:OidFreshest))
  }
}

function Test-CrlDaCa([byte[]]$CrlDer, [byte[]]$CaDer) {
  # A CRL e da CA do lab (nome E chave) e nao aponta CRL delta.
  $d = New-Object System.Collections.ArrayList
  $i = Get-CrlInfo $CrlDer; $c = Get-CertNomes $CaDer
  if ($i.Emissor -ne $c.Sujeito) { [void]$d.Add("CRL de outro emissor") }
  if ($i.Aki -eq "" -or $i.Aki -ne $c.Ski) { [void]$d.Add("AKI da CRL '$($i.Aki)' difere do SKI da CA '$($c.Ski)'") }
  if ($i.TemDelta) { [void]$d.Add("CRL traz Freshest CRL: delta ainda ligada") }
  $d.ToArray()
}

function Test-UrlEmpresa([string]$Url, [string]$NomeEsperado) {
  # URL de cliente: http, host = dc01.delinea.lab (nunca IP), sem espaco cru,
  # sem '+', caminho /CertEnroll/<nome esperado>.
  if ($Url -match "\s") { return "tem espaco cru" }
  if ($Url.Contains("+")) { return "tem '+' (exigiria double-escape)" }
  $u = $null
  if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return "nao e URL absoluta" }
  if ($u.Scheme -ne "http") { return "esquema $($u.Scheme), esperado http" }
  if ($u.Host -ne $script:HostPki) { return "host $($u.Host), esperado $($script:HostPki)" }
  if (-not $u.IsDefaultPort) { return "porta $($u.Port), esperado 80" }
  $caminho = [Uri]::UnescapeDataString($u.AbsolutePath)
  if ($caminho -ine ("/CertEnroll/" + $NomeEsperado)) { return "caminho '$caminho', esperado /CertEnroll/$NomeEsperado" }
  ""
}

function Test-LeafUrls($U, $Nomes) {
  # O certificado emitido DEPOIS da configuracao: exatamente uma URL http de
  # CDP e uma de caIssuers, as nossas; nenhuma URL de OCSP (fora do escopo).
  $d = New-Object System.Collections.ArrayList
  $cdp = @($U.Cdp | Where-Object { $_ -match "^https?://" })
  $cai = @($U.CaIssuers | Where-Object { $_ -match "^https?://" })
  if ($cdp.Count -ne 1) { [void]$d.Add("CDP http: esperado 1, lido $($cdp.Count) [" + ($cdp -join ", ") + "]") }
  else { $m = Test-UrlEmpresa $cdp[0] $Nomes.Crl; if ($m) { [void]$d.Add("CDP $($cdp[0]): $m") } }
  if ($cai.Count -ne 1) { [void]$d.Add("caIssuers http: esperado 1, lido $($cai.Count) [" + ($cai -join ", ") + "]") }
  else { $m = Test-UrlEmpresa $cai[0] $Nomes.Crt; if ($m) { [void]$d.Add("caIssuers $($cai[0]): $m") } }
  if (@($U.Ocsp).Count -gt 0) { [void]$d.Add("AIA traz OCSP [" + (@($U.Ocsp) -join ", ") + "]: fora do escopo do v3") }
  $d.ToArray()
}

function Test-FatosDoLab($F) {
  # TRAVA DO ALVO. Qualquer divergencia impede toda escrita (rc=2).
  $d = New-Object System.Collections.ArrayList
  if ("$($F.Computador)" -ine $script:LabComputador) { [void]$d.Add("host '$($F.Computador)', esperado $($script:LabComputador)") }
  if (-not $F.ParteDoDominio -or "$($F.Dominio)" -ine $script:LabDominio) { [void]$d.Add("dominio '$($F.Dominio)' (membro=$($F.ParteDoDominio)), esperado $($script:LabDominio)") }
  if ("$($F.CaNome)" -cne $script:LabCa) { [void]$d.Add("CA ativa '$($F.CaNome)', esperada '$($script:LabCa)'") }
  if ("$($F.CaAtiva)" -cne $script:LabCa) { [void]$d.Add("chave Active '$($F.CaAtiva)' (nome sanitizado), esperada '$($script:LabCa)'") }
  if ($null -eq $F.CaTipo -or "$($F.CaTipo)" -ne "$($script:LabCaTipo)") { [void]$d.Add("CAType '$($F.CaTipo)', esperado $($script:LabCaTipo) (Enterprise Root)") }
  if ("$($F.CaServidor)" -ine $script:HostPki) { [void]$d.Add("CAServerName '$($F.CaServidor)', esperado $($script:HostPki)") }
  if ("$($F.CaCertificados)" -ne "1") { [void]$d.Add("CA com $($F.CaCertificados) certificado(s) em CACertHash, esperado 1 (sufixos %4/%8 vazios)") }
  if ("$($F.CaSujeitoCn)" -cne $script:LabCa) { [void]$d.Add("certificado da CA com CN '$($F.CaSujeitoCn)', esperado '$($script:LabCa)'") }
  if ([string]::IsNullOrEmpty($F.CaSujeitoHex) -or $F.CaSujeitoHex -ne $F.CaEmissorHex) { [void]$d.Add("certificado da CA nao e autoassinado (emissor difere do sujeito)") }
  $esp = Format-Sha $F.CaShaEsperado
  if ($esp -eq "") { [void]$d.Add("sem -CaSha256 (o sha256 da CA medido no passo 1): sem ancora, nada e escrito") }
  elseif ($esp -ne (Format-Sha $F.CaSha256)) { [void]$d.Add("sha256 da CA $($F.CaSha256) difere do -CaSha256 informado") }
  foreach ($p in @($F.PastasAntigasPresentes)) { if ($p) { [void]$d.Add("pasta de estado do v1/v2 presente ($p): o v2 (NO-GO) pode ter rodado; conferir a mao") } }
  $e = $F.Estado
  if ($null -ne $e) {
    if ("$($e.versao)" -cne $script:Versao) { [void]$d.Add("estado.json de versao '$($e.versao)', esperado $($script:Versao)") }
    if ("$($e.host)" -ine "$($F.Computador)") { [void]$d.Add("estado.json do host '$($e.host)'") }
    if ("$($e.ca)" -cne "$($F.CaConfig)") { [void]$d.Add("estado.json da CA '$($e.ca)', ativa '$($F.CaConfig)'") }
    if ((Format-Sha $e.ca_sha256) -ne (Format-Sha $F.CaSha256)) { [void]$d.Add("estado.json de outro certificado de CA ($($e.ca_sha256))") }
  } elseif ($F.PastaEstadoComArquivos) { [void]$d.Add("$($script:Pasta) tem arquivos e nao tem estado.json (estado ambiguo)") }
  $d.ToArray()
}

function Get-ValoresAlvo($Ca) {
  # Os TRES valores que o v3 pode mudar, como listas planas de texto.
  @(
    (New-Object PSObject -Property @{ nome = "CRLPublicationURLs"; tipo = "multi"; atual = @($Ca.Cdp); alvo = (Get-ListaAlvo @($Ca.Cdp) $script:EntradaCdp) }),
    (New-Object PSObject -Property @{ nome = "CACertPublicationURLs"; tipo = "multi"; atual = @($Ca.Aia); alvo = (Get-ListaAlvo @($Ca.Aia) $script:EntradaAia) }),
    (New-Object PSObject -Property @{ nome = "CRLDeltaPeriodUnits"; tipo = "dword"; atual = @("$($Ca.Delta)"); alvo = @("0") })
  )
}

function Test-PreConfig($Ca, $Est, [string[]]$VdirSaida, $VdirRc) {
  # Validacao ANTES de configurar (so leitura). Devolve divergencias.
  $d = New-Object System.Collections.ArrayList
  foreach ($x in @(Test-Publicacao @($Ca.Cdp) $script:EntradaCdp)) { [void]$d.Add("CRLPublicationURLs: $x") }
  foreach ($x in @(Test-Publicacao @($Ca.Aia) $script:EntradaAia)) { [void]$d.Add("CACertPublicationURLs: $x") }
  $m = Test-Delta "$($Ca.Delta)"; if ($m) { [void]$d.Add($m) }
  $n = Get-NomesPublicados $Ca
  foreach ($x in @($n.Crl, $n.Crt)) { $m = Test-NomePublicado $x; if ($m) { [void]$d.Add($m) } }
  $m = Test-VdirCanonico $VdirRc $VdirSaida $script:CertEnroll; if ($m) { [void]$d.Add($m) }
  if ($null -eq $Est) {
    # Sem estado: a CA ainda nao pode ter a nossa entrada (quem pos?).
    if (@($Ca.Cdp) -ccontains $script:EntradaCdp -or @($Ca.Aia) -ccontains $script:EntradaAia) { [void]$d.Add("CA ja tem a entrada http deste script sem estado.json (estado ambiguo)") }
  } else {
    foreach ($x in @(Test-EstadoCoerente $Est $Ca)) { [void]$d.Add($x) }
  }
  $d.ToArray()
}

function Get-ValorAtual($Ca, [string]$Nome) {
  switch ($Nome) {
    "CRLPublicationURLs" { return , @($Ca.Cdp) }
    "CACertPublicationURLs" { return , @($Ca.Aia) }
    "CRLDeltaPeriodUnits" { return , @("$($Ca.Delta)") }
  }
  throw "valor desconhecido: $Nome"
}

function Test-EstadoCoerente($Est, $Ca) {
  # Cada valor registrado tem de estar no original ou no gravado por nos.
  $d = New-Object System.Collections.ArrayList
  foreach ($v in @($Est.valores)) {
    if (-not (Test-ListaPlana $v.original) -or -not (Test-ListaPlana $v.gravado)) { [void]$d.Add("estado.json: $($v.nome) nao e lista plana"); continue }
    $at = Get-ValorAtual $Ca "$($v.nome)"
    if (-not (Test-ListaIgual $at @($v.original)) -and -not (Test-ListaIgual $at @($v.gravado))) {
      [void]$d.Add("$($v.nome) mudou fora deste script: atual [" + (@($at) -join " | ") + "]")
    }
  }
  $d.ToArray()
}

function Get-PlanoDesfazer($Est, $Ca) {
  # Rollback SO do que este script mudou. Por valor registrado:
  #   atual = gravado  -> restaurar o original;
  #   atual = original -> nada (ja original, ou a rodada caiu antes da escrita);
  #   outro            -> alheio: preservar e acusar.
  $r = New-Object System.Collections.ArrayList
  foreach ($v in @($Est.valores)) {
    $acao = "alheio"
    if (-not (Test-ListaPlana $v.original) -or -not (Test-ListaPlana $v.gravado)) { $acao = "estado-invalido" }
    else {
      $at = Get-ValorAtual $Ca "$($v.nome)"
      if (Test-ListaIgual $at @($v.original)) { $acao = "ja-original" }
      elseif (Test-ListaIgual $at @($v.gravado)) { $acao = "restaurar" }
    }
    [void]$r.Add((New-Object PSObject -Property @{ nome = "$($v.nome)"; tipo = "$($v.tipo)"; acao = $acao; original = @($v.original) }))
  }
  $r.ToArray()
}

function Get-AcaoArquivo([string]$ShaAtual, [string]$ShaNovo, $Reg) {
  # Publicacao de .crl/.crt na pasta do vdir. Nunca sobrescreve arquivo
  # alheio: ausente -> criar (com dono); igual -> nada; nosso e intacto ->
  # atualizar; qualquer outro -> recusar.
  if ($ShaAtual -eq $ShaNovo -and $ShaAtual) { return "igual" }
  if (-not $ShaAtual) {
    if ($null -ne $Reg -and -not $Reg.criado) { return "recusar" }
    return "criar"
  }
  if ($null -ne $Reg -and $Reg.criado -and $ShaAtual -eq "$($Reg.sha256_gravado)") { return "atualizar" }
  "recusar"
}

function Get-AcaoDesfazerArquivo([string]$ShaAtual, $Reg) {
  if (-not $Reg.criado) { return "alheio-mantido" }
  if (-not $ShaAtual) { return "ja-ausente" }
  if ($ShaAtual -eq "$($Reg.sha256_gravado)") { return "apagar" }
  "mudou-mantido"
}

function Get-AcaoRevogar($Linha) {
  # Consulta antes de revogar: o banco da CA decide.
  if ($null -eq $Linha) { return "recusar" }
  if ("$($Linha.Disposicao)" -eq "$($script:DispRevogado)") { return "ja-revogado" }
  if ("$($Linha.Disposicao)" -eq "$($script:DispEmitido)") { return "revogar" }
  "recusar"
}

function Test-LeafVinculado($Reg, [byte[]]$Der, [byte[]]$CaDer, $Linha) {
  # O leaf e o registrado (serial, sha256, chave publica do pedido), o emissor
  # e a CA do lab (nome E chave: AKI = SKI) e o banco da CA diz o mesmo.
  $d = New-Object System.Collections.ArrayList
  $n = Get-CertNomes $Der; $c = Get-CertNomes $CaDer
  if ($n.Serial -ne "$($Reg.serial)") { [void]$d.Add("serial do arquivo $($n.Serial), registrado $($Reg.serial)") }
  if ((Get-Sha256Hex $Der) -ne "$($Reg.sha256)") { [void]$d.Add("sha256 do arquivo difere do registrado na emissao") }
  if ($n.Spki -ne "$($Reg.spki)") { [void]$d.Add("chave publica do leaf difere da do pedido gerado por este script") }
  if ($n.Emissor -ne $c.Sujeito) { [void]$d.Add("emissor do leaf nao e o sujeito da CA do lab") }
  if ($n.Aki -eq "" -or $n.Aki -ne $c.Ski) { [void]$d.Add("AKI do leaf '$($n.Aki)' difere do SKI da CA '$($c.Ski)' (outra chave de CA)") }
  if ((Get-Sha256Hex $CaDer) -ne "$($Reg.emissor_sha256)") { [void]$d.Add("leaf registrado sob outra CA ($($Reg.emissor_sha256))") }
  if ($null -eq $Linha) { [void]$d.Add("banco da CA sem linha para RequestId $($Reg.requestId)") }
  else {
    if ("$($Linha.RequestId)" -ne "$($Reg.requestId)") { [void]$d.Add("banco da CA: RequestId $($Linha.RequestId), registrado $($Reg.requestId)") }
    if ((Format-Serial "$($Linha.Serial)") -ne "$($Reg.serial)") { [void]$d.Add("banco da CA: serial $($Linha.Serial) para o RequestId, registrado $($Reg.serial)") }
    if ("$($Linha.CertSha256)" -ne "$($Reg.sha256)") { [void]$d.Add("banco da CA: certificado do RequestId difere do arquivo") }
  }
  $d.ToArray()
}

function ConvertTo-Pem([byte[]]$Der, [string]$Rotulo) {
  $b = [Convert]::ToBase64String($Der)
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("-----BEGIN $Rotulo-----`n")
  for ($i = 0; $i -lt $b.Length; $i += 64) { [void]$sb.Append($b.Substring($i, [Math]::Min(64, $b.Length - $i))).Append("`n") }
  [void]$sb.Append("-----END $Rotulo-----`n")
  $sb.ToString()
}

function New-PedidoEfemero([string]$Cn) {
  # PKCS#10 com chave RSA 2048 SO em memoria: nada e gravado em repositorio de
  # chaves (sem -DeleteKey depois). No Windows, RSACng efemero; fora dele (o
  # teste offline), RSA.Create. O tamanho e conferido nos dois.
  $rsa = $null
  if ($env:OS -eq "Windows_NT") { $rsa = New-Object System.Security.Cryptography.RSACng(2048) }
  else { $rsa = [System.Security.Cryptography.RSA]::Create(2048) }
  try {
    if ($rsa.ExportParameters($false).Modulus.Length -ne 256) { throw "chave efemera nao tem 2048 bits" }
    $dn = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=$Cn")
    $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest($dn, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    $san.AddDnsName($Cn)
    $req.CertificateExtensions.Add($san.Build())
    $csr = $req.CreateSigningRequest()
  } finally { $rsa.Dispose() }
  , $csr
}

# ---------------------------------------------------------------------------
# Saida, estado e transporte. Toda chamada externa passa por estas funcoes
# (o teste offline as troca por dubles e registra cada chamada).
# ---------------------------------------------------------------------------

function Say([string]$Texto) { [Console]::Out.WriteLine($Texto) }

function Write-Linha([string]$Estado, [string]$Item, [string]$Detalhe) {
  Say ("{0,-10} {1,-14} {2}" -f $Estado, $Item, $Detalhe)
  if ($Estado -eq "FAIL") { $script:Falhas++ }
  if ($Estado -eq "NAO_MEDIDO") { $script:NaoMedido++ }
}

function Invoke-Nativo([string]$Exe, [string[]]$Argumentos) {
  $ErrorActionPreference = "Continue"
  $out = & $Exe @Argumentos 2>&1 | ForEach-Object { "$_" }
  New-Object PSObject -Property @{ Rc = $LASTEXITCODE; Saida = @($out) }
}

function Read-Estado {
  if (Test-Path -LiteralPath $script:ArqEstado) { return (Get-Content -Raw -LiteralPath $script:ArqEstado | ConvertFrom-Json) }
  $null
}

function Save-Estado($Est) {
  # Grava em .tmp, troca e RELE: a lista lida tem de ser plana e igual a da
  # memoria (o defeito do v2 so aparecia depois da ida e volta pelo JSON).
  $tmp = $script:ArqEstado + ".tmp"
  $Est | ConvertTo-Json -Depth 8 | Set-Content -Encoding ASCII -LiteralPath $tmp
  Move-Item -Force -LiteralPath $tmp -Destination $script:ArqEstado
  $lido = Read-Estado
  foreach ($v in @($Est.valores)) {
    $l = @($lido.valores | Where-Object { $_.nome -eq $v.nome })
    if ($l.Count -ne 1 -or -not (Test-ListaPlana $l[0].original) -or -not (Test-ListaPlana $l[0].gravado) -or
      -not (Test-ListaIgual @($l[0].original) @($v.original)) -or -not (Test-ListaIgual @($l[0].gravado) @($v.gravado))) {
      throw (Get-Recusa "estado.json relido difere da memoria em $($v.nome) (lista nao plana?)")
    }
  }
}

function Set-Campo($Obj, [string]$Nome, $Valor) { $Obj | Add-Member -NotePropertyName $Nome -NotePropertyValue $Valor -Force }

function Get-ShaArquivo([string]$Caminho) {
  if (Test-Path -LiteralPath $Caminho -PathType Leaf) { return (Get-Sha256Hex ([IO.File]::ReadAllBytes($Caminho))) }
  if (Test-Path -LiteralPath $Caminho) { throw "$Caminho existe e nao e arquivo: recusado" }
  $null
}

function Get-CaInfo {
  $base = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
  $ativa = (Get-ItemProperty -Path $base -Name Active).Active
  $chave = Join-Path $base $ativa
  $p = Get-ItemProperty -Path $chave
  New-Object PSObject -Property @{
    Ativa = $ativa; Nome = $p.CommonName; Servidor = $p.CAServerName; Tipo = $p.CAType
    Config = ($p.CAServerName + "\" + $p.CommonName); Certificados = $(if ($null -eq $p.CACertHash) { 0 } else { @($p.CACertHash).Count })
    Cdp = @($p.CRLPublicationURLs); Aia = @($p.CACertPublicationURLs); Delta = $p.CRLDeltaPeriodUnits
  }
}

function Get-Computador {
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem
  New-Object PSObject -Property @{ Nome = $env:COMPUTERNAME; Dominio = $cs.Domain; ParteDoDominio = [bool]$cs.PartOfDomain }
}

function Get-TempArq([string]$Ext) { Join-Path ([IO.Path]::GetTempPath()) ("m100f9g-" + [guid]::NewGuid().ToString("N") + $Ext) }

function Get-CaCertDer {
  $tmp = Get-TempArq ".cer"
  try {
    $r = Invoke-Nativo "certutil" @("-ca.cert", $tmp)
    if ($r.Rc -ne 0 -or -not (Test-Path $tmp)) { throw "certutil -ca.cert falhou (rc=$($r.Rc))" }
    $c = Read-DerArquivo ([IO.File]::ReadAllBytes($tmp)) "CERTIFICATE"
  } finally { if (Test-Path $tmp) { Remove-Item -Force $tmp } }
  , $c.Der
}

function Get-CrlAtual([string]$Config) {
  # CRL base atual, direto da CA (nao do disco nem do HTTP).
  $tmp = Get-TempArq ".crl"
  try {
    $r = Invoke-Nativo "certutil" @("-config", $Config, "-getcrl", $tmp)
    if ($r.Rc -ne 0 -or -not (Test-Path $tmp)) { throw "certutil -getcrl falhou (rc=$($r.Rc))" }
    $c = Read-DerArquivo ([IO.File]::ReadAllBytes($tmp)) "X509 CRL"
  } finally { if (Test-Path $tmp) { Remove-Item -Force $tmp } }
  , $c.Der
}

function Get-CaTemplates {
  $r = Invoke-Nativo "certutil" @("-CATemplates")
  if ($r.Rc -ne 0) { throw "certutil -CATemplates falhou (rc=$($r.Rc))" }
  $t = New-Object System.Collections.ArrayList
  foreach ($l in $r.Saida) {
    if ($l -match "^CertUtil:") { continue }
    if ($l -match "^([A-Za-z0-9_\-\.]+): ") { [void]$t.Add($Matches[1]) }
  }
  $t.ToArray()
}

function Get-Vdir {
  if (-not (Test-Path -LiteralPath $script:AppCmd)) { return (New-Object PSObject -Property @{ Rc = 9009; Saida = @("appcmd ausente") }) }
  Invoke-Nativo $script:AppCmd @("list", "vdir", $script:VdirId, "/text:physicalPath")
}

function Get-Url([string]$Url) {
  # Baixa como cliente: sem proxy e sem cache local.
  $wc = New-Object System.Net.WebClient
  $wc.Proxy = $null
  $wc.CachePolicy = New-Object System.Net.Cache.RequestCachePolicy([System.Net.Cache.RequestCacheLevel]::NoCacheNoStore)
  try { , $wc.DownloadData($Url) } finally { $wc.Dispose() }
}

function Restart-CertSvc { Restart-Service -Name CertSvc -Force }

function Get-LinhaCa([string]$Config, $RequestId) {
  # Banco da CA pelo RequestId (ICertView, sem texto localizado do certutil).
  $rid = 0
  if (-not [int]::TryParse("$RequestId", [ref]$rid)) { return $null }
  $v = New-Object -ComObject CertificateAuthority.View
  $v.OpenConnection($Config)
  $cols = @("RequestID", "SerialNumber", "Request.Disposition", "Request.RevokedWhen", "RawCertificate")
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
      RequestId = $val["RequestID"]; Serial = $val["SerialNumber"]
      Disposicao = $val["Request.Disposition"]; RevogadoEm = $val["Request.RevokedWhen"]; CertSha256 = $sha
    }
  }
  $linha
}

# ---------------------------------------------------------------------------
# Trava e passos
# ---------------------------------------------------------------------------

function Get-FatosDoLab([string]$CaShaEsperado) {
  $pc = Get-Computador
  $ca = Get-CaInfo
  $caDer = Get-CaCertDer
  $nomes = Get-CertNomes $caDer
  $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $caDer)
  $cn = ""
  if ($x.Subject -match "(?:^|,\s*)CN=([^,]+)") { $cn = $Matches[1].Trim() }
  $pastaArqs = $false
  if (Test-Path -LiteralPath $script:Pasta) { $pastaArqs = @(Get-ChildItem -Force -LiteralPath $script:Pasta).Count -gt 0 }
  New-Object PSObject -Property @{
    Computador = $pc.Nome; Dominio = $pc.Dominio; ParteDoDominio = $pc.ParteDoDominio
    CaNome = $ca.Nome; CaAtiva = $ca.Ativa; CaTipo = $ca.Tipo; CaServidor = $ca.Servidor; CaConfig = $ca.Config
    CaCertificados = $ca.Certificados; CaSujeitoCn = $cn; CaSujeitoHex = $nomes.Sujeito; CaEmissorHex = $nomes.Emissor
    CaSha256 = (Get-Sha256Hex $caDer); CaShaEsperado = $CaShaEsperado
    PastasAntigasPresentes = @($script:PastasAntigas | Where-Object { Test-Path -LiteralPath $_ })
    Estado = (Read-Estado); PastaEstadoComArquivos = $pastaArqs; Ca = $ca; CaDer = $caDer
  }
}

function Assert-AlvoDoLab([string]$CaShaEsperado) {
  $f = Get-FatosDoLab $CaShaEsperado
  $div = @(Test-FatosDoLab $f)
  if ($div.Count -gt 0) {
    foreach ($x in $div) { Say ("RECUSADO   ALVO           " + $x) }
    throw (Get-Recusa "trava do alvo: $($div.Count) divergencia(s); NADA foi escrito")
  }
  Say ("# alvo conferido: " + $f.Computador + "." + $f.Dominio + " CA '" + $f.CaNome + "' Enterprise Root sha256=" + $f.CaSha256)
  $f
}

function Set-ValorCa($V, [string[]]$Valor) {
  if ($V.tipo -eq "dword") { $arg = "$($Valor[0])" } else { $arg = Join-ParaCertutil $Valor }
  Invoke-Nativo "certutil" @("-setreg", ("CA\" + $V.nome), $arg)
}

function Restart-Ca($Est) {
  Restart-CertSvc
  $ok = $false
  for ($i = 0; $i -lt 30; $i++) {
    $r = Invoke-Nativo "certutil" @("-ping")
    if ($r.Rc -eq 0) { $ok = $true; break }
    Start-Sleep -Seconds 2
  }
  if (-not $ok) { Write-Linha FAIL "CERTSVC" "certutil -ping nao respondeu em 60 s depois do restart"; return $false }
  Write-Linha PASS "CERTSVC" "reiniciado, certutil -ping rc=0"
  $true
}

function Publish-Crl($Est, $Ca) {
  $r = Invoke-Nativo "certutil" @("-crl")
  if ($r.Rc -ne 0) { Write-Linha FAIL "CRL-PUBLICADA" "certutil -crl rc=$($r.Rc)"; return }
  Write-Linha PASS "CRL-PUBLICADA" "certutil -crl rc=0"
}

function Publish-Arquivo($Est, [string]$Chave, [string]$Nome, [byte[]]$Bytes) {
  # Copia para a pasta que o vdir JA serve, com a regra de Get-AcaoArquivo.
  # Dono registrado no estado ANTES da escrita.
  $caminho = Join-Path $script:CertEnroll $Nome
  $novo = Get-Sha256Hex $Bytes
  $reg = $null
  foreach ($a in @($Est.arquivos)) { if ($a -and "$($a.chave)" -eq $Chave) { $reg = $a } }
  if ($null -ne $reg -and "$($reg.caminho)" -ne $caminho) { Write-Linha FAIL "ARQ-$Chave" "estado registra '$Chave' em outro caminho ($($reg.caminho)): nada escrito"; return }
  $atual = Get-ShaArquivo $caminho
  $acao = Get-AcaoArquivo $atual $novo $reg
  switch ($acao) {
    "igual" { Write-Linha PASS "ARQ-$Chave" "$caminho ja igual (sha256 $novo): nada escrito" }
    "recusar" { Write-Linha FAIL "ARQ-$Chave" "$caminho existe com outro conteudo (sha256 $atual) e nao e deste script: nada sobrescrito" }
    default {
      if ($null -eq $reg) {
        $reg = New-Object PSObject -Property @{ chave = $Chave; caminho = $caminho; criado = $true; sha256_gravado = $novo }
        Set-Campo $Est "arquivos" (@(@($Est.arquivos) | Where-Object { $_ }) + $reg)
      } else { $reg.sha256_gravado = $novo }
      Save-Estado $Est
      [IO.File]::WriteAllBytes($caminho, $Bytes)
      if ((Get-ShaArquivo $caminho) -ne $novo) { Write-Linha FAIL "ARQ-$Chave" "$caminho relido difere do gravado"; return }
      Write-Linha PASS "ARQ-$Chave" "$caminho $acao (sha256 $novo)"
    }
  }
}

function Test-Http([string]$Item, [string]$Url, [byte[]]$Esperado) {
  try {
    $b = Get-Url $Url
    if ((Get-Sha256Hex $b) -eq (Get-Sha256Hex $Esperado)) { Write-Linha PASS $Item "$Url : HTTP 200, $($b.Length) bytes, igual ao da CA"; return , $b }
    Write-Linha FAIL $Item "$Url : $($b.Length) bytes diferentes do da CA"
  } catch { Write-Linha FAIL $Item "$Url : $($_.Exception.Message)" }
  $null
}

function Test-CrlSerial([string]$Item, [byte[]]$CrlDer, [byte[]]$CaDer, [string]$Serial, [string]$Esperado) {
  foreach ($x in @(Test-CrlDaCa $CrlDer $CaDer)) { Write-Linha FAIL $Item $x; return }
  $obs = $(if ((Get-CrlInfo $CrlDer).Seriais -contains $Serial) { "revoked" } else { "good" })
  if ($obs -eq $Esperado) { Write-Linha PASS $Item "serial $Serial -> $obs na CRL da CA do lab (sem Freshest CRL)" }
  else { Write-Linha FAIL $Item "serial $Serial -> $obs, esperado $Esperado" }
}

# ---------------------------------------------------------------------------
# Acoes
# ---------------------------------------------------------------------------

function Invoke-Estado([string]$CaShaEsperado) {
  $f = Get-FatosDoLab $CaShaEsperado
  Say ("# CA ativa=" + $f.Ca.Ativa + " config=" + $f.CaConfig + " CAType=" + $f.CaTipo + " CACertHash=" + $f.CaCertificados + " CRLDeltaPeriodUnits=" + $f.Ca.Delta + " sha256=" + $f.CaSha256)
  Say ("# CRLPublicationURLs: " + (@($f.Ca.Cdp) -join " | "))
  Say ("# CACertPublicationURLs: " + (@($f.Ca.Aia) -join " | "))
  $vd = Get-Vdir
  Say ("# vdir $($script:VdirId): rc=$($vd.Rc) " + (@($vd.Saida) -join " "))
  foreach ($x in @(Test-FatosDoLab $f)) { Say ("# trava (informativo): " + $x) }
  foreach ($x in @(Test-PreConfig $f.Ca $f.Estado @($vd.Saida) $vd.Rc)) { Say ("# pre-config (informativo): " + $x) }
  if ($null -eq $f.Estado) { Say "# estado.json ausente: este script nunca mudou esta CA" }
  else { Say "# estado.json:"; Say ($f.Estado | ConvertTo-Json -Depth 8) }
}

function Invoke-Publicar([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $ca = $f.Ca; $caDer = $f.CaDer; $est = $f.Estado
  $vd = Get-Vdir
  $div = @(Test-PreConfig $ca $est @($vd.Saida) $vd.Rc)
  if ($div.Count -gt 0) {
    foreach ($x in $div) { Say ("RECUSADO   PRE-CONFIG     " + $x) }
    throw (Get-Recusa "validacao antes de configurar: $($div.Count) divergencia(s); NADA foi escrito")
  }
  Write-Linha PASS "PRE-CONFIG" "listas validas, delta legivel ($($ca.Delta)), nomes sem '+', vdir $($script:VdirId) -> $($script:CertEnroll)"
  $alvos = @(Get-ValoresAlvo $ca)
  if ($null -eq $est) {
    if (-not (Test-Path -LiteralPath $script:Pasta)) { New-Item -ItemType Directory -Path $script:Pasta | Out-Null }
    $vals = @(foreach ($a in $alvos) { New-Object PSObject -Property @{ nome = $a.nome; tipo = $a.tipo; original = [string[]]@($a.atual); gravado = [string[]]@($a.alvo); situacao = "original" } })
    $est = New-Object PSObject -Property @{
      versao = $script:Versao; host = $f.Computador; criado_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
      ca = $f.CaConfig; ca_sha256 = $f.CaSha256; valores = $vals; restartPendente = $false; arquivos = @(); leaf = $null
    }
    Save-Estado $est
    Write-Linha PASS "BACKUP" "valores originais em $($script:ArqEstado) (listas planas, relidas e conferidas)"
  } else { Write-Linha PASS "BACKUP" "estado.json de $($est.criado_utc) mantido (rerun)" }

  foreach ($a in $alvos) {
    $v = @($est.valores | Where-Object { $_.nome -eq $a.nome })[0]
    if (Test-ListaIgual @($a.atual) @($v.gravado)) { Write-Linha PASS "REG-$($a.nome)" "ja configurado, sem escrita"; continue }
    if (-not (Test-ListaIgual @($a.atual) @($v.original))) { Write-Linha FAIL "REG-$($a.nome)" "atual nao e o original registrado: nada escrito"; return }
    $v.situacao = "intencao"; $est.restartPendente = $true; Save-Estado $est
    $r = Set-ValorCa $v @($v.gravado)
    $lido = Get-ValorAtual (Get-CaInfo) $a.nome
    if ($r.Rc -eq 0 -and (Test-ListaIgual $lido @($v.gravado))) {
      $v.situacao = "gravado"; Save-Estado $est
      Write-Linha PASS "REG-$($a.nome)" ("gravado e relido: " + (@($lido) -join " | "))
    } else { Write-Linha FAIL "REG-$($a.nome)" ("certutil -setreg rc=$($r.Rc); relido: " + (@($lido) -join " | ")); return }
  }
  if ($est.restartPendente) {
    if (-not (Restart-Ca $est)) { return }
    $est.restartPendente = $false; Save-Estado $est
  } else { Write-Linha PASS "CERTSVC" "configuracao sem mudanca e sem restart pendente: CertSvc NAO reiniciado" }
  Publish-Crl $est $ca
  if ($script:Falhas -gt 0) { return }

  $nomes = Get-NomesPublicados $ca
  try { $crl = Get-CrlAtual $ca.Config } catch { Write-Linha FAIL "CRL-LIDA" $_.Exception.Message; return }
  foreach ($x in @(Test-CrlDaCa $crl $caDer)) { Write-Linha FAIL "CRL-LIDA" $x }
  if ($script:Falhas -gt 0) { return }
  Publish-Arquivo $est "crl" $nomes.Crl $crl
  Publish-Arquivo $est "crt" $nomes.Crt $caDer
  if ($script:Falhas -gt 0) { return }
  [void](Test-Http "HTTP-CRL" (Get-UrlPublicada $nomes.Crl) $crl)
  [void](Test-Http "HTTP-CRT" (Get-UrlPublicada $nomes.Crt) $caDer)
  Write-Linha NAO_MEDIDO "OCSP" "Online Responder NAO CONFIGURADO: fora do escopo do v3 (decisao do H1 sobre Enroll no OCSPResponseSigning)"
}

function Get-EstadoAplicado($F) {
  # EmitirTeste/Revogar so depois do Publicar completo.
  $est = $F.Estado
  if ($null -eq $est) { throw (Get-Recusa "sem estado.json: rode -Acao Publicar antes") }
  foreach ($v in @($est.valores)) {
    if (-not (Test-ListaIgual (Get-ValorAtual $F.Ca "$($v.nome)") @($v.gravado))) { throw (Get-Recusa "$($v.nome) nao esta no valor configurado: rode -Acao Publicar antes") }
  }
  if ($est.restartPendente) { throw (Get-Recusa "restart do CertSvc pendente: rode -Acao Publicar antes") }
  $est
}

function Invoke-EmitirTeste([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $est = Get-EstadoAplicado $f
  $ca = $f.Ca; $caDer = $f.CaDer
  $nomes = Get-NomesPublicados $ca
  if ($null -ne $est.leaf) { throw (Get-Recusa "leaf de teste ja registrado (serial $($est.leaf.serial)): use -Acao Revogar; nada reemitido") }
  if (@(Get-CaTemplates) -notcontains $script:TemplateLeaf) { throw (Get-Recusa "template $($script:TemplateLeaf) nao esta publicado na CA; o v3 nao publica template") }
  $cn = "m100-f9g-revogar.delinea.lab"
  $req = Join-Path $script:Pasta "leaf-revogar.req"
  $cer = Join-Path $script:Pasta "leaf-revogar.cer"
  foreach ($x in @($req, $cer)) { if (Test-Path -LiteralPath $x) { throw (Get-Recusa "$x existe sem leaf no estado.json; nada apagado") } }
  $csr = New-PedidoEfemero $cn
  [IO.File]::WriteAllText($req, (ConvertTo-Pem $csr "NEW CERTIFICATE REQUEST"))
  # Intencao ANTES do pedido: queda entre o -submit e o registro nao vira
  # segunda emissao silenciosa (o rerun recusa).
  $reg = New-Object PSObject -Property @{ cn = $cn; situacao = "pedido"; arquivo = $cer; spki = (Get-CsrSpki $csr); pedido_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
  Set-Campo $est "leaf" $reg; Save-Estado $est
  $r = Invoke-Nativo "certreq" @("-q", "-submit", "-config", $ca.Config, "-attrib", "CertificateTemplate:$($script:TemplateLeaf)", $req, $cer)
  $rid = "?"
  foreach ($l in $r.Saida) { if ($l -match "RequestId:\s*`"?(\d+)") { $rid = $Matches[1]; break } }
  if ($r.Rc -ne 0 -or -not (Test-Path -LiteralPath $cer)) { Write-Linha FAIL "LEAF" "certreq -submit rc=$($r.Rc) RequestId=$rid : $($r.Saida -join ' ')"; return }
  $c = Read-DerArquivo ([IO.File]::ReadAllBytes($cer)) "CERTIFICATE"
  $n = Get-CertNomes $c.Der
  Set-Campo $reg "serial" $n.Serial; Set-Campo $reg "requestId" $rid; Set-Campo $reg "sha256" (Get-Sha256Hex $c.Der); Set-Campo $reg "emissor_sha256" (Get-Sha256Hex $caDer)
  $div = @(Test-LeafVinculado $reg $c.Der $caDer (Get-LinhaCa $ca.Config $rid))
  if ($div.Count -gt 0) { Save-Estado $est; foreach ($x in $div) { Write-Linha FAIL "LEAF" $x }; return }
  $reg.situacao = "emitido"; Save-Estado $est
  Write-Linha PASS "LEAF" "CN=$cn serial=$($n.Serial) RequestId=$rid formato=$($c.Formato), chave publica = a do pedido efemero"
  $u = Get-LeafUrls $c.Der
  Say ("# leaf CDP=[" + (@($u.Cdp) -join ", ") + "] caIssuers=[" + (@($u.CaIssuers) -join ", ") + "] OCSP=[" + (@($u.Ocsp) -join ", ") + "]")
  $div = @(Test-LeafUrls $u $nomes)
  foreach ($x in $div) { Write-Linha FAIL "LEAF-URLS" $x }
  if ($div.Count -gt 0) { return }
  Write-Linha PASS "LEAF-URLS" "CDP e caIssuers http exatos em $($script:HostPki)/CertEnroll, sem OCSP"
  [void](Test-Http "HTTP-AIA-LEAF" @($u.CaIssuers | Where-Object { $_ -like "http://*" })[0] $caDer)
  try { $crlHttp = Get-Url @($u.Cdp | Where-Object { $_ -like "http://*" })[0]; Test-CrlSerial "CRL-ANTES" $crlHttp $caDer $n.Serial "good" } catch { Write-Linha FAIL "CRL-ANTES" $_.Exception.Message }
  Say "# leaf de teste (publico) para a sonda do lin-app01:"
  Say (ConvertTo-Pem $c.Der "CERTIFICATE")
}

function Invoke-Revogar([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $est = Get-EstadoAplicado $f
  $ca = $f.Ca; $caDer = $f.CaDer
  $reg = $est.leaf
  if ($null -eq $reg -or "$($reg.situacao)" -ne "emitido") { throw (Get-Recusa "sem leaf emitido no estado.json (situacao '$($reg.situacao)'): rode -Acao EmitirTeste; nada revogado") }
  $c = Read-DerArquivo ([IO.File]::ReadAllBytes("$($reg.arquivo)")) "CERTIFICATE"
  $linha = Get-LinhaCa $ca.Config $reg.requestId
  $div = @(Test-LeafVinculado $reg $c.Der $caDer $linha)
  if ($div.Count -gt 0) { foreach ($x in $div) { Write-Linha FAIL "REVOGA" $x }; return }
  switch (Get-AcaoRevogar $linha) {
    "ja-revogado" { Write-Linha PASS "REVOGA" "serial $($reg.serial) ja revogado no banco da CA (Disposition=21): sem novo -revoke" }
    "revogar" {
      $r = Invoke-Nativo "certutil" @("-config", $ca.Config, "-revoke", $reg.serial, "1")
      $l2 = Get-LinhaCa $ca.Config $reg.requestId
      if ($r.Rc -ne 0 -or (Get-AcaoRevogar $l2) -ne "ja-revogado") { Write-Linha FAIL "REVOGA" "certutil -revoke $($reg.serial) rc=$($r.Rc); Disposition relida=$($l2.Disposicao)"; return }
      Set-Campo $reg "revogado_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
      Write-Linha PASS "REVOGA" "serial $($reg.serial) revogado (motivo 1); banco da CA relido: Disposition=21"
    }
    default { Write-Linha FAIL "REVOGA" "banco da CA: RequestId $($reg.requestId) Disposition=$($linha.Disposicao) (nem emitido nem revogado): nada feito"; return }
  }
  Publish-Crl $est $ca
  if ($script:Falhas -gt 0) { return }
  $nomes = Get-NomesPublicados $ca
  try { $crl = Get-CrlAtual $ca.Config } catch { Write-Linha FAIL "CRL-LIDA" $_.Exception.Message; return }
  Publish-Arquivo $est "crl" $nomes.Crl $crl
  if ($script:Falhas -gt 0) { return }
  $u = Get-LeafUrls $c.Der
  $b = Test-Http "HTTP-CRL" @($u.Cdp | Where-Object { $_ -like "http://*" })[0] $crl
  if ($null -ne $b) { Test-CrlSerial "CRL-DEPOIS" $b $caDer $reg.serial "revoked" }
  Say "# agora, no lin-app01: sonda-pki.sh com o leaf impresso pelo EmitirTeste, --exigir crl --esperado revoked (APLICAR-F9G.md)"
}

# Dot-source (teste offline e desfazer) carrega so as funcoes.
if ($MyInvocation.InvocationName -eq ".") { return }

Say ("# adcs-empresa-v3 acao=$Acao host=" + $env:COMPUTERNAME + " medido_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say "uso: rode em PowerShell como administrador"; exit 2
}
if ((Get-Service -Name CertSvc -ErrorAction SilentlyContinue).Status -ne "Running") { Say "pre-condicao: CertSvc nao esta Running neste host"; exit 2 }

$recusado = $false
try {
  switch ($Acao) {
    "Estado" { Invoke-Estado $CaSha256 }
    "Publicar" { Invoke-Publicar $CaSha256 }
    "EmitirTeste" { Invoke-EmitirTeste $CaSha256 }
    "Revogar" { Invoke-Revogar $CaSha256 }
  }
} catch {
  if ($_.Exception.Message -like "RECUSADO:*") { Say $_.Exception.Message; $recusado = $true }
  else { Write-Linha FAIL "EXCECAO" ($_.Exception.Message + " (linha " + $_.InvocationInfo.ScriptLineNumber + ")") }
}
Say ("# fim adcs-empresa-v3 acao=$Acao falhas=" + $script:Falhas + " nao_medido=" + $script:NaoMedido + " recusado=" + $recusado)
if ($recusado) { exit 2 }
if ($script:Falhas -gt 0) { exit 1 }
if ($script:NaoMedido -gt 0) { exit 3 }
exit 0
