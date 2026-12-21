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
#      cada um dos tres valores que ESTE script mudou (situacao registrada e
#      atual = gravado). Nao apaga arquivo nenhum.
#
# NAO FAZ (proibido pelo card): escrever no AD (Configuration, template, ACL),
# publicar ou retirar template da CA, instalar ou remover funcao (Online
# Responder fica NAO CONFIGURADO: OCSP fora deste escopo, decisao do H1),
# -DeleteKey, cache de URL ou chain\*, requestFiltering, criar vdir.
# A chave do leaf de teste nasce em memoria (efemera) e nunca vai para um
# repositorio de chaves: nao ha chave para apagar depois.
#
# Rodada 2 (REPROVA 16178 do revisor, NO-GO 16176 do CISO no par
# 3bfed3fe/64f064a4): todo destino de ESCRITA da CA (flag 1 ou 64 em
# CRLPublicationURLs/CACertPublicationURLs) tem de ser arquivo direto na pasta
# canonica; o certutil -crl publica em TODOS os destinos configurados, entao
# uma entrada ldap/UNC/outra pasta com flag 1 faz o script RECUSAR (a CA de
# empresa traz ldap com flag 1 por padrao: remover entrada esta fora do escopo).
# Estado completo (3 valores exatos, alvo recalculado) em pasta com ACL so de
# Administradores/SYSTEM. HTTP sem redirect. Vdir, destinos e leaf relidos
# imediatamente antes de cada escrita, -crl e -revoke. Journal do desfazer
# antes da 1a restauracao, fechado so depois de restart e -crl.
#
# Rodada 3 (REPROVA 16189 do revisor, BLOQUEIA 16184 do CISO no par
# cfbf3d78/9fcf3719): dono Administradores/SYSTEM exigido tambem no
# estado.json, conferido a CADA gravacao (Save-Estado); nenhuma entrada da
# pasta canonica pode ser reparse point e cada nome FINAL expandido (CRL base,
# CRL delta '+' do bit 64, .crt, copias) tem de estar ausente ou ser arquivo
# regular (sem pasta, link ou hardlink), conferido antes de configurar, do
# restart, do -crl e de cada escrita; saida sem DN, caminho ou URL crua (so
# tipo sanitizado, nome de arquivo e contagem); o desfazer valida destinos
# antes do 1o -setreg e rele os tres valores antes do restart e antes de
# desfeito_utc.
#
# Antes de QUALQUER escrita (RECUSADO, rc=2): host DC01 no dominio
# delinea.lab, CA "Delinea Lab Issuing CA" Enterprise Root autoassinada com
# um so certificado, sha256 igual ao -CaSha256, estado.json completo, coerente
# e protegido, nenhuma pasta de estado do v1/v2, listas de publicacao validas
# (http SO a nossa entrada exata em dc01.delinea.lab; escrita SO na pasta
# canonica), CRLDeltaPeriodUnits legivel, nomes publicados sem '+' nem '%',
# vdir CertEnroll canonico, sem desvio (reparse point) no caminho nem em
# nenhum arquivo da pasta canonica, e nomes finais ausentes ou regulares.
#
# Acoes (-Acao): Estado (so le) | Publicar (a-d) | EmitirTeste (e, antes) |
# Revogar (e, depois).
# Saida: linhas "PASS|FAIL|NAO_MEDIDO ITEM detalhe". rc: 0 so PASS; 1 algum
# FAIL; 2 uso, pre-condicao ou RECUSADO (nada escrito); 3 sem FAIL, com
# NAO_MEDIDO. Nenhum segredo entra nem sai. A saida nao repete conteudo lido
# do sistema (entrada de publicacao, vdir, URL do certificado, estado.json,
# mensagem de excecao do .NET): so tipo sanitizado, nome de arquivo, flags,
# serial, sha256 e contagem.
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
$script:Versao = "f9g-v3.2"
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
# Bits de publicacao que fazem a CA ESCREVER no destino (certsrv.h):
# CSURL_SERVERPUBLISH (1) e CSURL_SERVERPUBLISHDELTA (64).
$script:BitsEscrita = 65
# Os tres valores que o v3 pode mudar, com o tipo. Nada alem disto.
$script:ValoresDoV3 = [ordered]@{ CRLPublicationURLs = "multi"; CACertPublicationURLs = "multi"; CRLDeltaPeriodUnits = "dword" }
$script:Situacoes = @("original", "intencao", "gravado", "restaurando", "restaurado")
# Pasta de estado: so Administradores (S-1-5-32-544) e SYSTEM (S-1-5-18).
$script:SidsEstado = @("S-1-5-32-544", "S-1-5-18")
$script:LeafCn = "m100-f9g-revogar.delinea.lab"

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
  # "65:C:\x\%3.crl" -> Flags 65, Local "C:\x\%3.crl". Sem flags: excecao
  # (sem repetir a entrada: a mensagem pode ir para a saida).
  if ($Entrada -notmatch "^(\d{1,4}):(.+)$") { throw "entrada de publicacao sem flags" }
  New-Object PSObject -Property @{ Flags = [int]$Matches[1]; Local = $Matches[2] }
}

function Test-DestinoCanonico([string]$Local) {
  # Destino de ESCRITA: so arquivo direto na pasta canonica (a que o vdir
  # serve). ldap:, UNC (\\host\...), file:, outra pasta, subpasta ou '..'
  # devolvem a divergencia.
  $i = $Local.LastIndexOf("\")
  if ($i -lt 1) { return "nao e caminho local de arquivo" }
  $pasta = [Environment]::ExpandEnvironmentVariables($Local.Substring(0, $i)).TrimEnd("\")
  $nome = $Local.Substring($i + 1)
  $can = [Environment]::ExpandEnvironmentVariables($script:CertEnroll).TrimEnd("\")
  if ($pasta -ine $can) { return "pasta nao e a canonica" }
  if ($nome -eq "" -or $nome -eq "." -or $nome -eq ".." -or $nome.IndexOfAny([char[]]@('/', ':', '*', '?', '"', '<', '>', '|')) -ge 0) { return "nome de arquivo invalido" }
  ""
}

function Test-Publicacao([string[]]$Atual, [string]$Desejada) {
  # Valida a lista ANTES de configurar e antes de cada -crl. Devolve
  # divergencias (vazio = ok). So aceita http/https se for EXATAMENTE a nossa
  # entrada. Toda entrada com bit de escrita (1 ou 64) tem de ter destino na
  # pasta canonica: o certutil -crl escreve em TODOS os destinos com esses
  # bits, entao ldap (AD Configuration), UNC ou outra pasta seria escrita fora
  # do escopo. Entrada sem bit de escrita (so ponteiro no certificado) passa.
  # Mensagem com a entrada SANITIZADA (flags e tipo), nunca a crua: DN, UNC e
  # caminho nao vao para a saida (REPROVA 16189 item 3).
  $d = New-Object System.Collections.ArrayList
  $nossas = 0
  foreach ($e in @($Atual)) {
    if ([string]::IsNullOrEmpty($e)) { [void]$d.Add("entrada vazia na lista"); continue }
    if ($e.Contains('\n') -or $e.Contains('"')) { [void]$d.Add("entrada nao representavel no certutil -setreg (\n literal ou aspas)"); continue }
    try { $p = Split-Entrada $e } catch { [void]$d.Add($_.Exception.Message); continue }
    if ($e -ceq $Desejada) { $nossas++; continue }
    if ($p.Local -match "^\s*https?://") { [void]$d.Add("URL web que nao e a deste script: " + (Format-EntradaSanitizada $e)); continue }
    if (($p.Flags -band $script:BitsEscrita) -ne 0) {
      $m = Test-DestinoCanonico $p.Local
      if ($m) { [void]$d.Add("destino de escrita (flags $($p.Flags)) fora da pasta canonica: " + (Format-EntradaSanitizada $e) + " ($m)") }
    }
  }
  if ($nossas -gt 1) { [void]$d.Add("entrada http deste script repetida ($nossas vezes)") }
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
    if ([string]::IsNullOrEmpty($e) -or $e.Contains('\n') -or $e.Contains('"')) { throw "entrada nao representavel no certutil -setreg (vazia, \n literal ou aspas)" }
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

function Get-NomesFinais($Ca) {
  # Nomes FINAIS (expandidos) que a CA escreve na pasta canonica, a partir de
  # TODA entrada com bit de escrita de CDP e AIA (parecer F-9k 16184 item 2):
  # bit 1 -> CRL base (%9 vazio) ou certificado da CA; bit 64 -> CRL delta
  # (%9 = '+'), mesmo com CRLDeltaPeriodUnits=0, porque o rollback pode
  # restaurar a delta. Mais os nomes que o Publicar copia. Variaveis
  # aceitas no nome: %1 (servidor), %3 (nome da CA), %4 e %8 (sufixos vazios:
  # a trava exige um so certificado de CA) e %9. Qualquer outra (ou '%' solto)
  # deixa o nome final ambiguo: divergencia. Saida sem caminho nem nome cru.
  $nomes = New-Object System.Collections.ArrayList; $div = New-Object System.Collections.ArrayList
  foreach ($lista in @(@{ Rot = "CDP"; Ent = @($Ca.Cdp) }, @{ Rot = "AIA"; Ent = @($Ca.Aia) })) {
    $i = 0
    foreach ($e in $lista.Ent) {
      $i++
      try { $p = Split-Entrada $e } catch { continue }
      if (($p.Flags -band $script:BitsEscrita) -eq 0 -or (Test-DestinoCanonico $p.Local) -ne "") { continue }
      $arq = $p.Local.Substring($p.Local.LastIndexOf("\") + 1)
      # %10/%11 existem no certutil: '%1' seguido de digito tambem e ambiguo.
      if ($arq -match "%(?![13489](?!\d))") { [void]$div.Add("$($lista.Rot) entrada $i (flags $($p.Flags)): nome com variavel fora de %1 %3 %4 %8 %9 (nome final ambiguo)"); continue }
      $base = $arq.Replace("%1", "$($Ca.Servidor)").Replace("%3", "$($Ca.Ativa)").Replace("%4", "").Replace("%8", "")
      if (($p.Flags -band 1) -ne 0) { [void]$nomes.Add((New-Object PSObject -Property @{ Rotulo = "$($lista.Rot)-$i-base"; Nome = $base.Replace("%9", "") })) }
      if (($p.Flags -band 64) -ne 0) { [void]$nomes.Add((New-Object PSObject -Property @{ Rotulo = "$($lista.Rot)-$i-delta"; Nome = $base.Replace("%9", "+") })) }
    }
  }
  $n = Get-NomesPublicados $Ca
  [void]$nomes.Add((New-Object PSObject -Property @{ Rotulo = "copia-crl"; Nome = $n.Crl }))
  [void]$nomes.Add((New-Object PSObject -Property @{ Rotulo = "copia-crt"; Nome = $n.Crt }))
  New-Object PSObject -Property @{ Nomes = $nomes.ToArray(); Div = $div.ToArray() }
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
  if ($p -ine $c) { return "vdir $($script:VdirId) aponta para outra pasta, nao a canonica: nada criado" }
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
  if ($u.Scheme -ne "http") { return "esquema diferente de http" }
  if ($u.Host -ne $script:HostPki) { return "host diferente de $($script:HostPki)" }
  if (-not $u.IsDefaultPort) { return "porta diferente de 80" }
  $caminho = [Uri]::UnescapeDataString($u.AbsolutePath)
  if ($caminho -ine ("/CertEnroll/" + $NomeEsperado)) { return "caminho diferente de /CertEnroll/$NomeEsperado" }
  ""
}

function Test-LeafUrls($U, $Nomes) {
  # O certificado emitido DEPOIS da configuracao: exatamente uma URL http de
  # CDP e uma de caIssuers, as nossas; nenhuma URL de OCSP (fora do escopo).
  # Mensagens com contagem e motivo, sem a URL lida do certificado.
  $d = New-Object System.Collections.ArrayList
  $cdp = @($U.Cdp | Where-Object { $_ -match "^https?://" })
  $cai = @($U.CaIssuers | Where-Object { $_ -match "^https?://" })
  if ($cdp.Count -ne 1) { [void]$d.Add("CDP http: esperado 1, lido $($cdp.Count)") }
  else { $m = Test-UrlEmpresa $cdp[0] $Nomes.Crl; if ($m) { [void]$d.Add("CDP http: $m") } }
  if ($cai.Count -ne 1) { [void]$d.Add("caIssuers http: esperado 1, lido $($cai.Count)") }
  else { $m = Test-UrlEmpresa $cai[0] $Nomes.Crt; if ($m) { [void]$d.Add("caIssuers http: $m") } }
  if (@($U.Ocsp).Count -gt 0) { [void]$d.Add("AIA traz $(@($U.Ocsp).Count) URL(s) de OCSP: fora do escopo do v3") }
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
  foreach ($p in @($F.PastasAntigasPresentes)) { if ($p) { [void]$d.Add("pasta de estado do v1/v2 (atlas-m100-f9b) presente: o v2 (NO-GO) pode ter rodado; conferir a mao") } }
  $e = $F.Estado
  foreach ($x in @(Test-RegrasAcl $F.AclPasta "pasta de estado")) { if ($F.PastaExiste) { [void]$d.Add($x) } }
  foreach ($x in @(Test-RegrasAcl $F.AclEstado "estado.json" $false)) { if ($null -ne $e) { [void]$d.Add($x) } }
  if ($null -ne $e) {
    # Conteudo do estado.json nao vai para a saida: so o campo que diverge.
    if ("$($e.versao)" -cne $script:Versao) { [void]$d.Add("estado.json de outra versao, esperado $($script:Versao)") }
    if ("$($e.host)" -ine "$($F.Computador)") { [void]$d.Add("estado.json de outro host") }
    if ("$($e.ca)" -cne "$($F.CaConfig)") { [void]$d.Add("estado.json de outra CA (config)") }
    if ((Format-Sha $e.ca_sha256) -ne (Format-Sha $F.CaSha256)) { [void]$d.Add("estado.json de outro certificado de CA (sha256)") }
  } elseif ($F.PastaEstadoComArquivos) { [void]$d.Add("pasta de estado (atlas-m100-f9g) tem arquivos e nao tem estado.json (estado ambiguo)") }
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
    foreach ($x in @(Test-EstadoCompleto $Est)) { [void]$d.Add($x) }
    if ($null -ne $Est.desfazer) { [void]$d.Add("estado.json com rollback iniciado ou concluido: Publicar nao reaplica (conferir a mao)") }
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
  # Cada valor registrado tem de estar no original ou no gravado por nos. Igual
  # ao gravado sem intencao registrada (situacao original) e autoria inferida
  # por igualdade: ambiguo, recusa.
  $d = New-Object System.Collections.ArrayList
  foreach ($v in @($Est.valores)) {
    if (-not (Test-ListaPlana $v.original) -or -not (Test-ListaPlana $v.gravado)) { [void]$d.Add("estado.json: $($v.nome) nao e lista plana"); continue }
    $at = Get-ValorAtual $Ca "$($v.nome)"
    $eOrig = Test-ListaIgual $at @($v.original); $eGrav = Test-ListaIgual $at @($v.gravado)
    if (-not $eOrig -and -not $eGrav) {
      [void]$d.Add("$($v.nome) mudou fora deste script: atual com " + @($at).Count + " item(ns), nem o original nem o gravado")
    } elseif ($eGrav -and -not $eOrig -and "$($v.situacao)" -ceq "original") {
      [void]$d.Add("$($v.nome) ja esta no valor gravado sem intencao registrada (situacao original): autoria nao provada")
    }
  }
  $d.ToArray()
}

function Test-EstadoCompleto($Est) {
  # O estado.json tem de ter EXATAMENTE os tres valores do v3, cada um uma vez,
  # com o tipo certo, listas planas, original legivel, gravado = alvo
  # RECALCULADO do original e situacao conhecida. valores=[] ou faltando um
  # nome: recusa (parecer 16176 item 4, REPROVA 16178 item 2).
  $d = New-Object System.Collections.ArrayList
  if ($null -eq $Est) { [void]$d.Add("sem estado.json"); return $d.ToArray() }
  $vals = @($Est.valores | Where-Object { $null -ne $_ })
  if ($vals.Count -ne $script:ValoresDoV3.Count) { [void]$d.Add("estado.json com $($vals.Count) valor(es), esperado exatamente $($script:ValoresDoV3.Count)") }
  foreach ($nome in @($script:ValoresDoV3.Keys)) {
    $tipo = $script:ValoresDoV3[$nome]
    $m = @($vals | Where-Object { "$($_.nome)" -ceq $nome })
    if ($m.Count -ne 1) { [void]$d.Add("estado.json: $nome aparece $($m.Count) vez(es), esperado 1"); continue }
    $v = $m[0]
    if ("$($v.tipo)" -cne $tipo) { [void]$d.Add("estado.json: $nome com tipo inesperado, esperado $tipo"); continue }
    if (-not (Test-ListaPlana $v.original) -or -not (Test-ListaPlana $v.gravado)) { [void]$d.Add("estado.json: $nome nao e lista plana"); continue }
    if ($script:Situacoes -cnotcontains "$($v.situacao)") { [void]$d.Add("estado.json: $nome com situacao desconhecida") }
    $orig = @($v.original)
    if ($tipo -eq "dword") {
      if ($orig.Count -ne 1 -or (Test-Delta "$($orig[0])")) { [void]$d.Add("estado.json: $nome original ilegivel") }
      $alvo = @("0")
    } else {
      if ($orig.Count -lt 1) { [void]$d.Add("estado.json: $nome original vazio") }
      $ent = $(if ($nome -ceq "CRLPublicationURLs") { $script:EntradaCdp } else { $script:EntradaAia })
      $alvo = [string[]](Get-ListaAlvo $orig $ent)
    }
    if (-not (Test-ListaIgual @($v.gravado) $alvo)) { [void]$d.Add("estado.json: $nome gravado difere do alvo recalculado do original") }
  }
  if ($Est.restartPendente -isnot [bool]) { [void]$d.Add("estado.json: restartPendente nao e booleano") }
  $d.ToArray()
}

function Test-EstadoAplicado($Est, $Ca) {
  # EmitirTeste/Revogar so depois de um Publicar COMPLETO: estado completo,
  # valores no gravado com autoria registrada, sem restart pendente, fase
  # publicado_utc confirmada e nenhum rollback iniciado.
  $d = New-Object System.Collections.ArrayList
  if ($null -eq $Est) { [void]$d.Add("sem estado.json: rode -Acao Publicar antes"); return $d.ToArray() }
  $completo = @(Test-EstadoCompleto $Est)
  foreach ($x in $completo) { [void]$d.Add($x) }
  if ($d.Count -gt 0) { return $d.ToArray() }
  foreach ($v in @($Est.valores)) {
    if (-not (Test-ListaIgual (Get-ValorAtual $Ca "$($v.nome)") @($v.gravado))) { [void]$d.Add("$($v.nome) nao esta no valor configurado: rode -Acao Publicar antes") }
    elseif ("$($v.situacao)" -cne "gravado" -and -not (Test-ListaIgual @($v.original) @($v.gravado))) { [void]$d.Add("$($v.nome) no gravado com situacao '$($v.situacao)': autoria nao confirmada") }
  }
  if ($Est.restartPendente) { [void]$d.Add("restart do CertSvc pendente: rode -Acao Publicar antes") }
  if ([string]::IsNullOrEmpty("$($Est.publicado_utc)")) { [void]$d.Add("Publicar nao concluiu (sem publicado_utc): rode -Acao Publicar antes") }
  if ($null -ne $Est.desfazer) { [void]$d.Add("rollback ja iniciado neste estado.json: nada emitido nem revogado") }
  $d.ToArray()
}

function Test-RegrasAcl($Acl, [string]$Rotulo, [bool]$Pasta = $true) {
  # ACL da pasta/arquivo de estado. Pasta: protegida (sem heranca do
  # ProgramData). Pasta E arquivo: dono Administradores/SYSTEM (o dono pode
  # reescrever a DACL; REPROVA 16189 item 1) e toda regra Allow so para
  # Administradores ou SYSTEM (o arquivo herda da pasta protegida). Entrada:
  # { Protegida; Dono (SID); Regras = @({ Sid; Tipo }) }, lida por Get-AclLocal.
  $d = New-Object System.Collections.ArrayList
  if ($null -eq $Acl) { [void]$d.Add("${Rotulo}: ACL nao lida"); return $d.ToArray() }
  if ($Pasta -and -not $Acl.Protegida) { [void]$d.Add("${Rotulo}: ACL herda do pai (nao protegida)") }
  if ($script:SidsEstado -cnotcontains "$($Acl.Dono)") { [void]$d.Add("${Rotulo}: dono $($Acl.Dono) nao e Administradores/SYSTEM") }
  $admin = 0
  foreach ($r in @($Acl.Regras)) {
    if ("$($r.Tipo)" -ne "Allow") { continue }
    if ($script:SidsEstado -cnotcontains "$($r.Sid)") { [void]$d.Add("${Rotulo}: acesso concedido a $($r.Sid)") }
    elseif ("$($r.Sid)" -ceq $script:SidsEstado[0]) { $admin++ }
  }
  if ($admin -eq 0) { [void]$d.Add("${Rotulo}: sem regra para Administradores") }
  $d.ToArray()
}

function Get-PlanoDesfazer($Est, $Ca) {
  # Rollback SO do que este script mudou. Por valor registrado:
  #   atual = original                          -> nada;
  #   atual = gravado E situacao de escrita nossa -> restaurar o original;
  #   outro (inclusive gravado com situacao original/restaurado) -> alheio.
  # Autoria nao e inferida por igualdade (parecer 16176 item 5).
  $r = New-Object System.Collections.ArrayList
  foreach ($v in @($Est.valores)) {
    $acao = "alheio"
    if (-not (Test-ListaPlana $v.original) -or -not (Test-ListaPlana $v.gravado)) { $acao = "estado-invalido" }
    else {
      $at = Get-ValorAtual $Ca "$($v.nome)"
      if (Test-ListaIgual $at @($v.original)) { $acao = "ja-original" }
      elseif ((Test-ListaIgual $at @($v.gravado)) -and @("intencao", "gravado", "restaurando") -ccontains "$($v.situacao)") { $acao = "restaurar" }
    }
    [void]$r.Add((New-Object PSObject -Property @{ nome = "$($v.nome)"; tipo = "$($v.tipo)"; acao = $acao; original = @($v.original) }))
  }
  $r.ToArray()
}

function Test-NoOriginal($Est, $Ca) {
  # Desfazer: cada um dos tres valores registrados, relido AGORA, igual ao
  # original. Chamada antes do restart e antes de desfeito_utc (REPROVA 16189
  # item 5): um terceiro que mexe durante a restauracao nao vira "desfeito".
  $d = New-Object System.Collections.ArrayList
  foreach ($v in @($Est.valores)) {
    if (-not (Test-ListaIgual (Get-ValorAtual $Ca "$($v.nome)") @($v.original))) { [void]$d.Add("$($v.nome) relido difere do original") }
  }
  $d.ToArray()
}

function Get-AcaoArquivo([string]$ShaAtual, [string]$ShaNovo, $Reg) {
  # Publicacao de .crl/.crt na pasta do vdir. Nunca sobrescreve arquivo
  # alheio: ausente -> criar (exclusivo, dono registrado SO depois); igual ->
  # nada; nosso e intacto -> atualizar; qualquer outro -> recusar.
  if ($ShaAtual -eq $ShaNovo -and $ShaAtual) { return "igual" }
  if (-not $ShaAtual) {
    if ($null -ne $Reg -and -not $Reg.criado) { return "recusar" }
    return "criar"
  }
  if ($null -ne $Reg -and $Reg.criado -and $ShaAtual -eq "$($Reg.sha256_gravado)") { return "atualizar" }
  "recusar"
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

function Format-Excecao($Erro) {
  # Mensagem de throw "texto" do proprio script sai (ja escrita sem caminho,
  # DN ou URL); a de .NET/cmdlet pode trazer caminho ou URL: sai so o tipo
  # (REPROVA 16189 item 3).
  $e = $Erro.Exception
  if ($e.GetType() -eq [System.Management.Automation.RuntimeException] -and $null -eq $e.InnerException) { return $e.Message }
  "excecao " + $e.GetType().Name + " (detalhe do sistema omitido: pode conter caminho)"
}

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
  # Dono e ACL conferidos a CADA troca, antes de confiar no arquivo (parecer
  # F-9k 16184 item 3): o arquivo novo pode sair com o dono padrao do token.
  $dacl = @(Test-RegrasAcl (Get-AclLocal $script:ArqEstado) "estado.json" $false)
  if ($dacl.Count -gt 0) {
    foreach ($x in $dacl) { Write-Linha FAIL "ESTADO-ACL" $x }
    throw "estado.json gravado sem dono/ACL so de Administradores/SYSTEM: parado antes de confiar nele"
  }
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
  if (Test-Path -LiteralPath $Caminho) { throw "nome existe e nao e arquivo: recusado" }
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
  # UM GET como cliente: sem proxy, sem cache local e SEM seguir redirect
  # (REPROVA 16178 item 3). Devolve o status lido da resposta, a URL que
  # respondeu e o corpo; quem chama exige 200 direto. Erro de transporte sem
  # resposta HTTP sobe como excecao.
  $req = [System.Net.WebRequest]::Create($Url)
  if ($req -isnot [System.Net.HttpWebRequest]) { throw "URL nao e http" }
  $req.AllowAutoRedirect = $false
  $req.Proxy = $null
  $req.CachePolicy = New-Object System.Net.Cache.RequestCachePolicy([System.Net.Cache.RequestCacheLevel]::NoCacheNoStore)
  $req.Timeout = 15000
  $resp = $null
  try { $resp = $req.GetResponse() } catch {
    $e = $_.Exception
    while ($null -ne $e -and $e -isnot [System.Net.WebException]) { $e = $e.InnerException }
    if ($null -eq $e -or $null -eq $e.Response) { throw }
    $resp = $e.Response
  }
  try {
    $ms = New-Object System.IO.MemoryStream
    $s = $resp.GetResponseStream(); $s.CopyTo($ms); $s.Dispose()
    New-Object PSObject -Property @{ Status = [int]$resp.StatusCode; Url = $resp.ResponseUri.AbsoluteUri; Bytes = $ms.ToArray() }
  } finally { $resp.Close() }
}

function Get-AclLocal([string]$Caminho) {
  # ACL de arquivo/pasta local como { Protegida; Dono; Regras } (SIDs).
  $a = Get-Acl -LiteralPath $Caminho
  $sid = [System.Security.Principal.SecurityIdentifier]
  $regras = @(foreach ($r in $a.GetAccessRules($true, $true, $sid)) { New-Object PSObject -Property @{ Sid = $r.IdentityReference.Value; Tipo = "$($r.AccessControlType)" } })
  New-Object PSObject -Property @{ Protegida = $a.AreAccessRulesProtected; Dono = $a.GetOwner($sid).Value; Regras = $regras }
}

function New-PastaProtegida([string]$Caminho) {
  # Cria a pasta de estado JA com a ACL final (sem heranca; dono e acesso so
  # Administradores e SYSTEM), num passo so. ACL de pasta LOCAL do
  # ProgramData; nada de AD.
  $sec = New-Object System.Security.AccessControl.DirectorySecurity
  $sec.SetAccessRuleProtection($true, $false)
  foreach ($s in $script:SidsEstado) {
    $id = New-Object System.Security.Principal.SecurityIdentifier($s)
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
  }
  $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:SidsEstado[0])))
  [void][System.IO.Directory]::CreateDirectory($Caminho, $sec)
}

function Test-PastaSemDesvio([string]$Caminho) {
  # A pasta tem de existir, ser pasta, e nem ela nem um ancestral pode ser
  # reparse point (junction/symlink): a escrita iria para outro lugar.
  if (-not (Test-Path -LiteralPath $Caminho -PathType Container)) { return "pasta canonica ausente" }
  $p = $Caminho
  while (-not [string]::IsNullOrEmpty($p)) {
    $i = Get-Item -Force -LiteralPath $p
    if (($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "pasta canonica (ou um ancestral) e reparse point (junction/symlink): escrita desviada" }
    $p = Split-Path -Parent $p
  }
  ""
}

function Test-ArquivosSemDesvio([string]$Caminho) {
  # Arquivo FINAL (REPROVA 16189 item 2): a CA escreve por NOME (%3%8.crl,
  # %1_%3%4.crt) no -crl e no restart, e seguiria um link para fora da pasta.
  # Nao expande os nomes: QUALQUER entrada reparse point (symlink/junction,
  # inclusive pendurada) na pasta canonica recusa. Saida so com a contagem.
  if (-not (Test-Path -LiteralPath $Caminho -PathType Container)) { return "pasta canonica ausente" }
  $n = @((New-Object IO.DirectoryInfo($Caminho)).EnumerateFileSystemInfos() | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }).Count
  if ($n -gt 0) { return "pasta canonica com $n entrada(s) reparse point (symlink/junction): escrita da CA seria desviada" }
  ""
}

function Test-ArquivosFinais($Ca) {
  # Cada nome FINAL de Get-NomesFinais na pasta canonica tem de estar AUSENTE
  # ou ser arquivo REGULAR: nem pasta, nem reparse point, nem hardlink (um
  # hardlink e o mesmo arquivo em outro lugar: a escrita da CA o alteraria).
  # Parecer F-9k 16184 item 2. Devolve divergencias, so com o rotulo.
  $r = Get-NomesFinais $Ca
  $d = New-Object System.Collections.ArrayList
  foreach ($x in @($r.Div)) { [void]$d.Add($x) }
  if (-not (Test-Path -LiteralPath $script:CertEnroll -PathType Container)) { [void]$d.Add("pasta canonica ausente"); return $d.ToArray() }
  $todas = @((New-Object IO.DirectoryInfo($script:CertEnroll)).EnumerateFileSystemInfos())
  foreach ($n in @($r.Nomes)) {
    $achou = @($todas | Where-Object { $_.Name -ieq $n.Nome })
    if ($achou.Count -eq 0) { continue }
    $m = ""
    if ($achou.Count -gt 1) { $m = "mais de uma entrada com o mesmo nome (caixa diferente)" }
    elseif ($achou[0] -isnot [IO.FileInfo]) { $m = "existe e nao e arquivo (pasta)" }
    elseif (($achou[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $m = "e reparse point (symlink/junction)" }
    else {
      $lt = "$((Get-Item -Force -LiteralPath $achou[0].FullName).LinkType)"
      if ($lt -ne "") { $m = "e link ($lt): a escrita alteraria o arquivo em outro lugar" }
    }
    if ($m) { [void]$d.Add("arquivo final $($n.Rotulo) $m") }
  }
  $d.ToArray()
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
  $pastaArqs = $false; $pastaExiste = $false; $aclPasta = $null; $aclEstado = $null
  if (Test-Path -LiteralPath $script:Pasta) {
    $pastaExiste = $true
    $pastaArqs = @(Get-ChildItem -Force -LiteralPath $script:Pasta).Count -gt 0
    $aclPasta = Get-AclLocal $script:Pasta
    if (Test-Path -LiteralPath $script:ArqEstado) { $aclEstado = Get-AclLocal $script:ArqEstado }
  }
  New-Object PSObject -Property @{
    Computador = $pc.Nome; Dominio = $pc.Dominio; ParteDoDominio = $pc.ParteDoDominio
    CaNome = $ca.Nome; CaAtiva = $ca.Ativa; CaTipo = $ca.Tipo; CaServidor = $ca.Servidor; CaConfig = $ca.Config
    CaCertificados = $ca.Certificados; CaSujeitoCn = $cn; CaSujeitoHex = $nomes.Sujeito; CaEmissorHex = $nomes.Emissor
    CaSha256 = (Get-Sha256Hex $caDer); CaShaEsperado = $CaShaEsperado
    PastasAntigasPresentes = @($script:PastasAntigas | Where-Object { Test-Path -LiteralPath $_ })
    Estado = (Read-Estado); PastaEstadoComArquivos = $pastaArqs; Ca = $ca; CaDer = $caDer
    PastaExiste = $pastaExiste; AclPasta = $aclPasta; AclEstado = $aclEstado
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

function Test-DestinosAgora {
  # Rele, IMEDIATAMENTE antes de uma escrita de arquivo ou de um certutil
  # -crl, a configuracao de publicacao da CA, o vdir e o caminho fisico
  # (REPROVA 16178 item 6). Devolve divergencias.
  $d = New-Object System.Collections.ArrayList
  $ca = Get-CaInfo
  foreach ($x in @(Test-Publicacao @($ca.Cdp) $script:EntradaCdp)) { [void]$d.Add("CRLPublicationURLs: $x") }
  foreach ($x in @(Test-Publicacao @($ca.Aia) $script:EntradaAia)) { [void]$d.Add("CACertPublicationURLs: $x") }
  $vd = Get-Vdir
  $m = Test-VdirCanonico $vd.Rc @($vd.Saida) $script:CertEnroll; if ($m) { [void]$d.Add($m) }
  $m = Test-PastaSemDesvio $script:CertEnroll; if ($m) { [void]$d.Add($m) }
  $m = Test-ArquivosSemDesvio $script:CertEnroll; if ($m) { [void]$d.Add($m) }
  foreach ($x in @(Test-ArquivosFinais $ca)) { [void]$d.Add($x) }
  $d.ToArray()
}

function Assert-DestinosAgora([string]$Item, [string]$Antes) {
  $div = @(Test-DestinosAgora)
  foreach ($x in $div) { Write-Linha FAIL $Item ("revalidacao antes de " + $Antes + ": " + $x + " (nada escrito)") }
  $div.Count -eq 0
}

function Publish-Crl($Est, $Ca) {
  # certutil -crl escreve em todo destino configurado: so depois de reler
  # que todos sao a pasta canonica.
  if (-not (Assert-DestinosAgora "CRL-PUBLICADA" "certutil -crl")) { return $false }
  $r = Invoke-Nativo "certutil" @("-crl")
  if ($r.Rc -ne 0) { Write-Linha FAIL "CRL-PUBLICADA" "certutil -crl rc=$($r.Rc)"; return $false }
  Write-Linha PASS "CRL-PUBLICADA" "certutil -crl rc=0 (destinos relidos: so a pasta canonica)"
  $true
}

function Publish-Arquivo($Est, [string]$Chave, [string]$Nome, [byte[]]$Bytes) {
  # Copia para a pasta que o vdir JA serve, com a regra de Get-AcaoArquivo.
  # Vdir e destinos relidos antes; nome ilegivel (link pendurado, pasta) e
  # FAIL sem escrita; criacao EXCLUSIVA (CreateNew: falha se o nome ja
  # existe); dono registrado so DEPOIS de gravar e reler (parecer 16176 item 3).
  if (-not (Assert-DestinosAgora "ARQ-$Chave" "gravar $Nome")) { return }
  $caminho = Join-Path $script:CertEnroll $Nome
  $novo = Get-Sha256Hex $Bytes
  $reg = $null
  foreach ($a in @($Est.arquivos)) { if ($a -and "$($a.chave)" -eq $Chave) { $reg = $a } }
  if ($null -ne $reg -and "$($reg.caminho)" -ne $caminho) { Write-Linha FAIL "ARQ-$Chave" "estado registra '$Chave' em outro caminho: nada escrito"; return }
  try { $atual = Get-ShaArquivo $caminho } catch { Write-Linha FAIL "ARQ-$Chave" ("'$Nome' ilegivel (" + (Format-Excecao $_) + "): nada escrito"); return }
  $acao = Get-AcaoArquivo $atual $novo $reg
  switch ($acao) {
    "igual" { Write-Linha PASS "ARQ-$Chave" "'$Nome' ja igual (sha256 $novo): nada escrito" }
    "recusar" { Write-Linha FAIL "ARQ-$Chave" "'$Nome' existe com outro conteudo (sha256 $atual) e nao e deste script: nada sobrescrito" }
    default {
      $alvo = $caminho
      if ($acao -eq "atualizar") { $alvo = $caminho + ".f9g-novo" }
      $fs = [IO.File]::Open($alvo, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
      try { $fs.Write($Bytes, 0, $Bytes.Length) } finally { $fs.Dispose() }
      if ((Get-ShaArquivo $alvo) -ne $novo) { Write-Linha FAIL "ARQ-$Chave" "'$Nome' (temporario) relido difere do gravado"; return }
      if ($acao -eq "atualizar") {
        # O nosso tem de continuar intacto ate a troca.
        if ((Get-ShaArquivo $caminho) -ne "$($reg.sha256_gravado)") { Write-Linha FAIL "ARQ-$Chave" "'$Nome' mudou durante a atualizacao: '$Nome.f9g-novo' deixado para conferencia"; return }
        Move-Item -Force -LiteralPath $alvo -Destination $caminho
        if ((Get-ShaArquivo $caminho) -ne $novo) { Write-Linha FAIL "ARQ-$Chave" "'$Nome' relido difere do gravado"; return }
        $reg.sha256_gravado = $novo
      } else {
        $reg = New-Object PSObject -Property @{ chave = $Chave; caminho = $caminho; criado = $true; sha256_gravado = $novo }
        Set-Campo $Est "arquivos" (@(@($Est.arquivos) | Where-Object { $_ }) + $reg)
      }
      Save-Estado $Est
      Write-Linha PASS "ARQ-$Chave" "'$Nome' $acao na pasta canonica (sha256 $novo)"
    }
  }
}

function Test-Http([string]$Item, [string]$Url, [string]$NomeEsperado, [byte[]]$Esperado) {
  # A URL e conferida ANTES do acesso (http, dc01.delinea.lab:80,
  # /CertEnroll/<nome>); um GET, sem redirect; PASS so com status 200 LIDO
  # da resposta, da propria URL, e corpo igual ao esperado. A saida cita o
  # nome esperado, nunca a URL (que pode vir do certificado).
  $m = Test-UrlEmpresa $Url $NomeEsperado
  if ($m) { Write-Linha FAIL $Item "URL de '$NomeEsperado' recusada antes do acesso ($m)"; return $null }
  try { $r = Get-Url $Url } catch { Write-Linha FAIL $Item ("GET de '$NomeEsperado': " + (Format-Excecao $_)); return $null }
  if ($r.Status -ne 200) { Write-Linha FAIL $Item "GET de '$NomeEsperado': HTTP $($r.Status), esperado 200 direto (redirect nao e seguido)"; return $null }
  if ((Get-Sha256Hex $r.Bytes) -ne (Get-Sha256Hex $Esperado)) { Write-Linha FAIL $Item "GET de '$NomeEsperado': HTTP 200 com $($r.Bytes.Length) bytes diferentes do da CA"; return $null }
  Write-Linha PASS $Item "GET de '$NomeEsperado' em $($script:HostPki)/CertEnroll: HTTP 200 direto (sem redirect), $($r.Bytes.Length) bytes, igual ao da CA"
  , $r.Bytes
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

function Format-EntradaSanitizada([string]$Entrada) {
  # Para a saida do Estado: flags e TIPO de destino, sem caminho/DN/host
  # (parecer 16176: registrar so campos sanitizados).
  try { $p = Split-Entrada $Entrada } catch { return "ilegivel" }
  $t = "outro"
  if ($Entrada -ceq $script:EntradaCdp -or $Entrada -ceq $script:EntradaAia) { $t = "http-deste-script" }
  elseif ($p.Local -match "^\s*https?://") { $t = "http-alheio" }
  elseif ($p.Local -match "^\s*ldap:") { $t = "ldap" }
  elseif ($p.Local.StartsWith("\\")) { $t = "unc" }
  elseif ((Test-DestinoCanonico $p.Local) -eq "") { $t = "local-canonico" }
  elseif ($p.Local -match "^[A-Za-z]:\\") { $t = "local-outra-pasta" }
  $w = $(if (($p.Flags -band $script:BitsEscrita) -ne 0) { "escreve" } else { "so-ponteiro" })
  "$($p.Flags):$t($w)"
}

function Invoke-Estado([string]$CaShaEsperado) {
  # So le. Saida sanitizada: nada de caminho, DN ou estado.json inteiro.
  $f = Get-FatosDoLab $CaShaEsperado
  Say ("# CA CAType=" + $f.CaTipo + " CACertHash=" + $f.CaCertificados + " CRLDeltaPeriodUnits=" + $f.Ca.Delta + " sha256=" + $f.CaSha256)
  Say ("# CRLPublicationURLs: " + (@(@($f.Ca.Cdp) | ForEach-Object { Format-EntradaSanitizada $_ }) -join " "))
  Say ("# CACertPublicationURLs: " + (@(@($f.Ca.Aia) | ForEach-Object { Format-EntradaSanitizada $_ }) -join " "))
  $vd = Get-Vdir
  $mv = Test-VdirCanonico $vd.Rc @($vd.Saida) $script:CertEnroll
  Say ("# vdir $($script:VdirId): " + $(if ($mv) { "NAO canonico" } else { "canonico" }))
  foreach ($x in @(Test-FatosDoLab $f)) { Say ("# trava (informativo): " + $x) }
  foreach ($x in @(Test-PreConfig $f.Ca $f.Estado @($vd.Saida) $vd.Rc)) { Say ("# pre-config (informativo): " + $x) }
  $e = $f.Estado
  if ($null -eq $e) { Say "# estado.json ausente: este script nunca mudou esta CA"; return }
  Say ("# estado.json versao=" + $e.versao + " criado_utc=" + $e.criado_utc + " restartPendente=" + $e.restartPendente + " publicado_utc=" + $e.publicado_utc)
  foreach ($v in @($e.valores)) { Say ("#   " + $v.nome + " situacao=" + $v.situacao + " original=" + @($v.original).Count + " item(ns) gravado=" + @($v.gravado).Count + " item(ns)") }
  if ($null -ne $e.leaf) { Say ("#   leaf situacao=" + $e.leaf.situacao + " serial=" + $e.leaf.serial) }
  if ($null -ne $e.desfazer) { Say ("#   desfazer pendente=" + $e.desfazer.pendente + " desfeito_utc=" + $e.desfazer.desfeito_utc) }
}

function Invoke-Publicar([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $ca = $f.Ca; $caDer = $f.CaDer; $est = $f.Estado
  $vd = Get-Vdir
  $div = @(Test-PreConfig $ca $est @($vd.Saida) $vd.Rc)
  $m = Test-PastaSemDesvio $script:CertEnroll; if ($m) { $div += $m }
  $m = Test-ArquivosSemDesvio $script:CertEnroll; if ($m) { $div += $m }
  foreach ($x in @(Test-ArquivosFinais $ca)) { $div += $x }
  if ($div.Count -gt 0) {
    foreach ($x in $div) { Say ("RECUSADO   PRE-CONFIG     " + $x) }
    throw (Get-Recusa "validacao antes de configurar: $($div.Count) divergencia(s); NADA foi escrito")
  }
  Write-Linha PASS "PRE-CONFIG" "listas validas (escrita so na pasta canonica), delta legivel ($($ca.Delta)), nomes sem '+', vdir $($script:VdirId) na pasta canonica, sem reparse point"
  $alvos = @(Get-ValoresAlvo $ca)
  if ($null -eq $est) {
    if (-not (Test-Path -LiteralPath $script:Pasta)) { New-PastaProtegida $script:Pasta }
    $dacl = @(Test-RegrasAcl (Get-AclLocal $script:Pasta) "pasta de estado")
    if ($dacl.Count -gt 0) { foreach ($x in $dacl) { Say ("RECUSADO   ESTADO-ACL     " + $x) }; throw (Get-Recusa "pasta de estado sem ACL so de Administradores/SYSTEM; nada configurado") }
    $vals = @(foreach ($a in $alvos) { New-Object PSObject -Property @{ nome = $a.nome; tipo = $a.tipo; original = [string[]]@($a.atual); gravado = [string[]]@($a.alvo); situacao = "original" } })
    $est = New-Object PSObject -Property @{
      versao = $script:Versao; host = $f.Computador; criado_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
      ca = $f.CaConfig; ca_sha256 = $f.CaSha256; valores = $vals; restartPendente = $false; arquivos = @(); leaf = $null; publicado_utc = $null
    }
    Save-Estado $est
    Write-Linha PASS "BACKUP" "valores originais no estado.json (listas planas, relidas; dono e ACL so Administradores/SYSTEM)"
  } else {
    if (-not [string]::IsNullOrEmpty("$($est.publicado_utc)")) { $est.publicado_utc = $null; Save-Estado $est }
    Write-Linha PASS "BACKUP" "estado.json de $($est.criado_utc) mantido (rerun)"
  }

  foreach ($a in $alvos) {
    $v = @($est.valores | Where-Object { $_.nome -eq $a.nome })[0]
    if (Test-ListaIgual @($a.atual) @($v.gravado)) { Write-Linha PASS "REG-$($a.nome)" "ja configurado, sem escrita"; continue }
    if (-not (Test-ListaIgual @($a.atual) @($v.original))) { Write-Linha FAIL "REG-$($a.nome)" "atual nao e o original registrado: nada escrito"; return }
    $v.situacao = "intencao"; $est.restartPendente = $true; Save-Estado $est
    $r = Set-ValorCa $v @($v.gravado)
    $lido = Get-ValorAtual (Get-CaInfo) $a.nome
    if ($r.Rc -eq 0 -and (Test-ListaIgual $lido @($v.gravado))) {
      $v.situacao = "gravado"; Save-Estado $est
      Write-Linha PASS "REG-$($a.nome)" ("gravado e relido: " + @($lido).Count + " item(ns)")
    } else { Write-Linha FAIL "REG-$($a.nome)" ("certutil -setreg rc=$($r.Rc); relido difere do gravado"); return }
  }
  if ($est.restartPendente) {
    # O restart tambem faz a CA escrever (certificado nos destinos locais):
    # destinos relidos antes, como no -crl.
    if (-not (Assert-DestinosAgora "CERTSVC" "reiniciar o CertSvc")) { return }
    if (-not (Restart-Ca $est)) { return }
    $est.restartPendente = $false; Save-Estado $est
  } else { Write-Linha PASS "CERTSVC" "configuracao sem mudanca e sem restart pendente: CertSvc NAO reiniciado" }
  if (-not (Publish-Crl $est $ca)) { return }

  $nomes = Get-NomesPublicados $ca
  try { $crl = Get-CrlAtual $ca.Config } catch { Write-Linha FAIL "CRL-LIDA" (Format-Excecao $_); return }
  foreach ($x in @(Test-CrlDaCa $crl $caDer)) { Write-Linha FAIL "CRL-LIDA" $x }
  if ($script:Falhas -gt 0) { return }
  Publish-Arquivo $est "crl" $nomes.Crl $crl
  Publish-Arquivo $est "crt" $nomes.Crt $caDer
  if ($script:Falhas -gt 0) { return }
  [void](Test-Http "HTTP-CRL" (Get-UrlPublicada $nomes.Crl) $nomes.Crl $crl)
  [void](Test-Http "HTTP-CRT" (Get-UrlPublicada $nomes.Crt) $nomes.Crt $caDer)
  if ($script:Falhas -gt 0) { return }
  # Fase confirmada: so agora EmitirTeste/Revogar aceitam este estado.
  Set-Campo $est "publicado_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
  Write-Linha PASS "FASE" "Publicar concluido e registrado (publicado_utc)"
  Write-Linha NAO_MEDIDO "OCSP" "Online Responder NAO CONFIGURADO: fora do escopo do v3 (decisao do H1 sobre Enroll no OCSPResponseSigning)"
}

function Get-EstadoAplicado($F) {
  # EmitirTeste/Revogar so depois do Publicar completo (Test-EstadoAplicado)
  # e com destinos/vdir relidos agora: preflight repetido antes de mutar.
  $div = @(Test-EstadoAplicado $F.Estado $F.Ca)
  foreach ($x in @(Test-DestinosAgora)) { $div += $x }
  if ($div.Count -gt 0) {
    foreach ($x in $div) { Say ("RECUSADO   APLICADO       " + $x) }
    throw (Get-Recusa "estado ou destinos nao conferem: $($div.Count) divergencia(s); nada emitido nem revogado")
  }
  $F.Estado
}

function Get-LeafAgora($Reg, $Ca, [byte[]]$CaDer) {
  # Rele o leaf do arquivo FIXO e a linha do banco da CA e confere o vinculo.
  # Chamada antes de qualquer acao e de novo imediatamente antes do -revoke.
  $d = New-Object System.Collections.ArrayList
  $fixo = Join-Path $script:Pasta "leaf-revogar.cer"
  $der = $null; $linha = $null
  if ("$($Reg.arquivo)" -cne $fixo) { [void]$d.Add("arquivo do leaf registrado nao e o fixo leaf-revogar.cer da pasta de estado") }
  elseif ("$($Reg.cn)" -cne $script:LeafCn) { [void]$d.Add("CN do leaf registrado nao e $($script:LeafCn)") }
  else {
    $der = (Read-DerArquivo ([IO.File]::ReadAllBytes($fixo)) "CERTIFICATE").Der
    $linha = Get-LinhaCa $Ca.Config $Reg.requestId
    foreach ($x in @(Test-LeafVinculado $Reg $der $CaDer $linha)) { [void]$d.Add($x) }
  }
  New-Object PSObject -Property @{ Div = $d.ToArray(); Der = $der; Linha = $linha }
}

function Invoke-EmitirTeste([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $est = Get-EstadoAplicado $f
  $ca = $f.Ca; $caDer = $f.CaDer
  $nomes = Get-NomesPublicados $ca
  if ($null -ne $est.leaf) { throw (Get-Recusa "leaf de teste ja registrado (serial $($est.leaf.serial)): use -Acao Revogar; nada reemitido") }
  if (@(Get-CaTemplates) -notcontains $script:TemplateLeaf) { throw (Get-Recusa "template $($script:TemplateLeaf) nao esta publicado na CA; o v3 nao publica template") }
  $cn = $script:LeafCn
  $req = Join-Path $script:Pasta "leaf-revogar.req"
  $cer = Join-Path $script:Pasta "leaf-revogar.cer"
  foreach ($x in @($req, $cer)) { if (Test-Path -LiteralPath $x) { throw (Get-Recusa ((Split-Path -Leaf $x) + " existe na pasta de estado sem leaf no estado.json; nada apagado")) } }
  $csr = New-PedidoEfemero $cn
  [IO.File]::WriteAllText($req, (ConvertTo-Pem $csr "NEW CERTIFICATE REQUEST"))
  # Intencao ANTES do pedido: queda entre o -submit e o registro nao vira
  # segunda emissao silenciosa (o rerun recusa).
  $reg = New-Object PSObject -Property @{ cn = $cn; situacao = "pedido"; arquivo = $cer; spki = (Get-CsrSpki $csr); pedido_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
  Set-Campo $est "leaf" $reg; Save-Estado $est
  $r = Invoke-Nativo "certreq" @("-q", "-submit", "-config", $ca.Config, "-attrib", "CertificateTemplate:$($script:TemplateLeaf)", $req, $cer)
  $rid = "?"
  foreach ($l in $r.Saida) { if ($l -match "RequestId:\s*`"?(\d+)") { $rid = $Matches[1]; break } }
  if ($r.Rc -ne 0 -or -not (Test-Path -LiteralPath $cer)) { Write-Linha FAIL "LEAF" "certreq -submit rc=$($r.Rc) RequestId=$rid (saida do certreq omitida: pode conter caminho)"; return }
  $c = Read-DerArquivo ([IO.File]::ReadAllBytes($cer)) "CERTIFICATE"
  $n = Get-CertNomes $c.Der
  Set-Campo $reg "serial" $n.Serial; Set-Campo $reg "requestId" $rid; Set-Campo $reg "sha256" (Get-Sha256Hex $c.Der); Set-Campo $reg "emissor_sha256" (Get-Sha256Hex $caDer)
  $div = @(Test-LeafVinculado $reg $c.Der $caDer (Get-LinhaCa $ca.Config $rid))
  if ($div.Count -gt 0) { Save-Estado $est; foreach ($x in $div) { Write-Linha FAIL "LEAF" $x }; return }
  # Vinculado (nosso, provado) mas ainda NAO conferido: "emitido" so no fim.
  $reg.situacao = "vinculado"; Save-Estado $est
  Write-Linha PASS "LEAF" "leaf '$cn' serial=$($n.Serial) RequestId=$rid formato=$($c.Formato), chave publica = a do pedido efemero"
  $u = Get-LeafUrls $c.Der
  Say ("# leaf: " + @($u.Cdp).Count + " URL(s) de CDP, " + @($u.CaIssuers).Count + " de caIssuers, " + @($u.Ocsp).Count + " de OCSP")
  $div = @(Test-LeafUrls $u $nomes)
  foreach ($x in $div) { Write-Linha FAIL "LEAF-URLS" $x }
  if ($div.Count -gt 0) { return }
  Write-Linha PASS "LEAF-URLS" "CDP e caIssuers http exatos em $($script:HostPki)/CertEnroll, sem OCSP"
  [void](Test-Http "HTTP-AIA-LEAF" @($u.CaIssuers | Where-Object { $_ -like "http://*" })[0] $nomes.Crt $caDer)
  # A CRL servida tem de ser a ATUAL da CA (bytes) antes de declarar good.
  try { $crlCa = Get-CrlAtual $ca.Config } catch { Write-Linha FAIL "CRL-ANTES" (Format-Excecao $_); return }
  $crlHttp = Test-Http "HTTP-CRL-ANTES" @($u.Cdp | Where-Object { $_ -like "http://*" })[0] $nomes.Crl $crlCa
  if ($null -ne $crlHttp) { Test-CrlSerial "CRL-ANTES" $crlHttp $caDer $n.Serial "good" }
  if ($script:Falhas -gt 0) { return }
  $reg.situacao = "emitido"; Save-Estado $est
  Say "# leaf de teste (publico) para a sonda do lin-app01:"
  Say (ConvertTo-Pem $c.Der "CERTIFICATE")
}

function Invoke-Revogar([string]$CaShaEsperado) {
  $f = Assert-AlvoDoLab $CaShaEsperado
  $est = Get-EstadoAplicado $f
  $ca = $f.Ca; $caDer = $f.CaDer
  $reg = $est.leaf
  if ($null -eq $reg -or @("vinculado", "emitido") -cnotcontains "$($reg.situacao)") { throw (Get-Recusa "sem leaf vinculado no estado.json: rode -Acao EmitirTeste; nada revogado") }
  $l = Get-LeafAgora $reg $ca $caDer
  if (@($l.Div).Count -gt 0) { foreach ($x in @($l.Div)) { Write-Linha FAIL "REVOGA" $x }; return }
  $linha = $l.Linha; $der = $l.Der
  switch (Get-AcaoRevogar $linha) {
    "ja-revogado" { Write-Linha PASS "REVOGA" "serial $($reg.serial) ja revogado no banco da CA (Disposition=21): sem novo -revoke" }
    "revogar" {
      # Releitura IMEDIATAMENTE antes do -revoke (REPROVA 16178 item 6).
      $l = Get-LeafAgora $reg $ca $caDer
      if (@($l.Div).Count -gt 0 -or (Get-AcaoRevogar $l.Linha) -ne "revogar") { foreach ($x in @($l.Div)) { Write-Linha FAIL "REVOGA" ("releitura antes do -revoke: " + $x) }; if (@($l.Div).Count -eq 0) { Write-Linha FAIL "REVOGA" "releitura antes do -revoke: Disposition mudou ($($l.Linha.Disposicao))" }; return }
      $r = Invoke-Nativo "certutil" @("-config", $ca.Config, "-revoke", $reg.serial, "1")
      $l2 = Get-LinhaCa $ca.Config $reg.requestId
      if ($r.Rc -ne 0 -or (Get-AcaoRevogar $l2) -ne "ja-revogado") { Write-Linha FAIL "REVOGA" "certutil -revoke $($reg.serial) rc=$($r.Rc); Disposition relida=$($l2.Disposicao)"; return }
      Set-Campo $reg "revogado_utc" (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Save-Estado $est
      Write-Linha PASS "REVOGA" "serial $($reg.serial) revogado (motivo 1); banco da CA relido: Disposition=21"
    }
    default { Write-Linha FAIL "REVOGA" "banco da CA: RequestId $($reg.requestId) Disposition=$($linha.Disposicao) (nem emitido nem revogado): nada feito"; return }
  }
  if (-not (Publish-Crl $est $ca)) { return }
  $nomes = Get-NomesPublicados $ca
  try { $crl = Get-CrlAtual $ca.Config } catch { Write-Linha FAIL "CRL-LIDA" (Format-Excecao $_); return }
  Publish-Arquivo $est "crl" $nomes.Crl $crl
  if ($script:Falhas -gt 0) { return }
  $u = Get-LeafUrls $der
  $b = Test-Http "HTTP-CRL" @($u.Cdp | Where-Object { $_ -like "http://*" })[0] $nomes.Crl $crl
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
  else { Write-Linha FAIL "EXCECAO" ((Format-Excecao $_) + " (linha " + $_.InvocationInfo.ScriptLineNumber + ")") }
}
Say ("# fim adcs-empresa-v3 acao=$Acao falhas=" + $script:Falhas + " nao_medido=" + $script:NaoMedido + " recusado=" + $recusado)
if ($recusado) { exit 2 }
if ($script:Falhas -gt 0) { exit 1 }
if ($script:NaoMedido -gt 0) { exit 3 }
exit 0
