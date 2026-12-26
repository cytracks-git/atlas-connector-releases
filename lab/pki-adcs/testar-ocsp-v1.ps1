# testar-ocsp-v1.ps1 - bateria OFFLINE do adcs-ocsp-v1.ps1 e do desfazer. As acoes
# de producao rodam inteiras; so as bordas do Windows sao dubles sobre $W, e toda
# mutacao entra em $W.Mut. O openssl faz a CA. Chamada por testar-ocsp-v1.sh,
# dentro da pasta das fixtures.
param([string]$Dir, [string]$Fix)
$ErrorActionPreference = "Stop"
$raiz = Join-Path ([IO.Path]::GetTempPath()) ("ocsp-" + [guid]::NewGuid().ToString("N"))
$env:ProgramData = Join-Path $raiz "pd"; $env:SystemRoot = Join-Path $raiz "sr"
[void](New-Item -ItemType Directory -Path $env:ProgramData, $env:SystemRoot)
function Sha([string]$Arq) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Arq).Hash }
$pin = Sha "$Fix/ca.der"; $selo = Sha "$Dir/SHA256SUMS"
. (Join-Path $Dir "adcs-ocsp-desfazer-v1.ps1") -CaSha256 $pin -ManifestoSha256 $selo -JanelaConfirmada
$CE = $script:CertEnroll; [void](New-Item -ItemType Directory -Path $CE)
$n = 0; $falhou = 0
function Confere([string]$Nome, $Ok, $Detalhe = "") { $script:n++; if ($Ok) { "ok   $Nome" } else { $script:falhou++; "FALHA $Nome :: $Detalhe" } }
function Ler([string]$Arq) { , [IO.File]::ReadAllBytes("$Fix/$Arq") }
function Obj($H) { New-Object PSObject -Property $H }
function Acl($Dono = "S-1-5-32-544", $Extra = @()) { Obj @{ Protegida = $true; Dono = $Dono; Regras = @(@("S-1-5-32-544", "S-1-5-18") + $Extra | ForEach-Object { Obj @{ Sid = $_; Tipo = "Allow" } }) } }
$dom = "S-1-5-21-1-2-3"; $enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55"; $auto = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"; $nada = "00000000-0000-0000-0000-000000000000"
function Regra($Sid, $Direitos, $Objeto = $nada, $Tipo = "Allow") { Obj @{ Sid = $Sid; Direitos = $Direitos; Objeto = $Objeto; Tipo = $Tipo } }
function Modelo($Extra = @(), $Grupos = @("$dom-516")) {
  Obj @{ Maquina = "$dom-1000"; Grupos = $Grupos; Dono = "$dom-519"; Ekus = @("1.3.6.1.5.5.7.3.9"); FlagsChave = 0
    Regras = @((Regra "$dom-512" 983551), (Regra "$dom-519" 983551), (Regra "S-1-5-11" 131220), (Regra "$dom-1000" 131092), (Regra "$dom-1000" 256 $enroll)) + $Extra }
}
$ocspSid = "S-1-5-80-3804348527-3718992918-2141599610-3686422417-2726379419"
function Chave($Exporta = $false, $Sids = @("S-1-5-32-544", "S-1-5-18", $ocspSid), $De = "resp") {
  Obj @{ Nome = "te-$De"; Arquivo = "arq-$De"; Provedor = $script:OcspKsp; Publica = (Get-PubDoCert (New-X509 (Ler "$De.der"))); Exportavel = $Exporta; Maquina = $true; AclLida = $true; SidServico = $ocspSid; SidAtivo = $true
    Regras = @($Sids | ForEach-Object { Obj @{ Sid = $_; Tipo = "AccessAllowed"; Mascara = [long]0x120089 } }) }
}
function Com($O, $Campo, $Valor) { $O.$Campo = $Valor; $O }
$cdpF = "2:http://dc01.delinea.lab/CertEnroll/%3%8.crl"; $aiaF = "2:http://dc01.delinea.lab/CertEnroll/%1_%3%4.crt"; $ocspF = "32:http://dc01.delinea.lab/ocsp"
$cdp0 = @("65:$CE\%3%8%9.crl"); $aia0 = @("1:$CE\%1_%3%4.crt")
$nomeCrl = "Delinea Lab Issuing CA.crl"; $f9gSerial = Format-Serial ((& openssl x509 -in f9g.pem -noout -serial) -replace "serial=", "")
function Linha($Id, [byte[]]$Der, $Disp) { Obj @{ RequestId = "$Id"; Serial = (Get-CertNomes $Der).Serial; CertSha256 = (Get-Sha256Hex $Der); Disposicao = $Disp; Der = $Der } }
function Reset {
  Get-ChildItem -Force $env:ProgramData, $CE | Remove-Item -Recurse -Force
  $script:W = @{ Mut = @(); Modelos = @("User", "WebServer"); Configs = @(); Cdp = $cdp0 + $cdpF; Aia = $aia0 + $aiaF; Delta = 0; Acl = (Acl); Modelo = (Modelo); Chave = (Chave)
    Pronto = @(); Resp = "resp"; Db = @((Linha 7 (Ler "f9g.der") 21)); FalhaSetreg = $false; Terceiro = $null; ExtLeaf = "ocsp.ext"; AclEm = ""; Ler = $null; Apagar = $null; Presenca = $null; NoHttp = $null; ForaDoBanco = $false }
  [void](New-Item -ItemType Directory (Split-Path $script:ArqF9g))
  $v = { param($nome, $tipo, $o, $g) Obj @{ nome = $nome; tipo = $tipo; original = [string[]]$o; gravado = [string[]]$g; situacao = "gravado" } }
  Obj @{ versao = "f9g-v3.2"; ca_sha256 = $pin; restartPendente = $false; publicado_utc = "2026-12-25T00:00:00Z"; desfazer = $null
    leaf = (Obj @{ serial = $f9gSerial; requestId = "7"; revogado_utc = "2026-12-25T01:00:00Z" })
    valores = @((& $v "CRLPublicationURLs" "multi" $cdp0 ($cdp0 + $cdpF)), (& $v "CACertPublicationURLs" "multi" $aia0 ($aia0 + $aiaF)), (& $v "CRLDeltaPeriodUnits" "dword" @("1") @("0"))) } | ConvertTo-Json -Depth 8 | Set-Content $script:ArqF9g
  [IO.File]::WriteAllBytes("$CE/dc01.delinea.lab_Delinea Lab Issuing CA.crt", (Ler "ca.der")); Publicar-Crl
  $script:OcspProva = ""; $script:OcspJanela = $true
}
function Publicar-Crl { & openssl ca -config ca.cnf -gencrl -out crl.pem 2>$null; & openssl crl -in crl.pem -outform DER -out "$CE/$nomeCrl" }
# Um duble esconderia borda que a producao chama e nao define: medir ANTES deles.
$soWindows = "Get-Service", "Restart-Service", "Get-CimInstance", "Get-Acl"
$soltos = foreach ($a in "adcs-ocsp-v1.ps1", "adcs-ocsp-desfazer-v1.ps1") {
  [Management.Automation.Language.Parser]::ParseFile("$Dir/$a", [ref]$null, [ref]$null).FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } |
    Where-Object { $_ -and $_ -ne 'Invoke-Ocsp$Acao' -and $soWindows -notcontains $_ -and -not (Get-Command $_ -ErrorAction SilentlyContinue) }
}
Confere "todo comando chamado esta definido" (@($soltos).Count -eq 0) (@($soltos | Sort-Object -Unique) -join ",")
# --- dubles das bordas ---
$script:Linhas = @(); $script:Vaza = @()
function Say([string]$T) { $script:Linhas += $T; if ($T -match "://|ldap:|DC=|[A-Za-z]:\\|$([regex]::Escape($raiz))") { $script:Vaza += $T } }
function Start-Sleep { }
function Get-Computador { Obj @{ Nome = "DC01"; Dominio = "delinea.lab"; ParteDoDominio = $true } }
function Get-CaInfo { Obj @{ Ativa = "Delinea Lab Issuing CA"; Nome = "Delinea Lab Issuing CA"; Servidor = "dc01.delinea.lab"; Tipo = 0; Certificados = 1; Config = "dc01.delinea.lab\Delinea Lab Issuing CA"; Cdp = [string[]]$W.Cdp; Aia = [string[]]$W.Aia; Delta = $W.Delta } }
function Get-CaCertDer { , (Ler "ca.der") }
function Get-CrlAtual { , [IO.File]::ReadAllBytes("$CE/$nomeCrl") }
function Get-CaTemplates { $W.Modelos }
function Get-Vdir { Obj @{ Rc = 0; Saida = @($CE) } }
function Get-Url([string]$Url) { if ($W.NoHttp) { [void](& $W.NoHttp) }; Obj @{ Status = 200; Url = $Url; Bytes = [IO.File]::ReadAllBytes("$CE/" + [Uri]::UnescapeDataString(([Uri]$Url).AbsolutePath.Substring(12))) } }
function Get-AclLocal([string]$C) { if ($W.AclEm -and $C -ne $W.AclEm) { Acl } else { $W.Acl } }
function New-PastaProtegida([string]$C) { [void](New-Item -ItemType Directory $C) }
function Restart-CertSvc { $W.Mut += "restart-ca" }
function Restart-OcspSvc { $W.Mut += "restart-ocsp" }
function Get-LinhaCa($C, $Id) { $W.Db | Where-Object { $_.RequestId -eq "$Id" } }
function Get-CertsVivos { foreach ($l in $W.Db) { if ($l.Disposicao -eq 20) { , $l.Der } } }
function Get-ModeloOcsp { $W.Modelo }
function Get-ResponderPronto { $W.Pronto }
function Get-ConfigsOcsp { $W.Configs }
function New-ConfigOcsp($Ca, [byte[]]$CaDer, [string]$Url) {
  $W.Mut += "config+"; $der = Ler "$($W.Resp).der"; if (-not $W.ForaDoBanco) { $W.Db += Linha 20 $der 20 }
  $W.Configs += Obj @{ Id = $script:OcspId; CaSha = (Get-Sha256Hex $CaDer); Erro = 0; Cert = $der; Flags = $script:OcspFlags; Modelo = "OCSPResponseSigning"; Crls = @($Url) }
}
function Remove-ConfigOcsp($Id) { $W.Mut += "config-"; $W.Configs = @($W.Configs | Where-Object { $_.Id -ne $Id }) }
# Chave: leitura pelo certificado, exclusao e presenca pelo identificador, cada uma com falha propria.
function Get-ChaveOcsp($Thumb) { if ($W.Ler) { & $W.Ler } else { $W.Chave } }
function Get-PresencaChave($Id) { if ($W.Presenca) { & $W.Presenca } elseif ($null -ne $W.Chave -and $W.Chave.Nome -ceq $Id.nome) { "presente" } else { "ausente" } }
function Remove-ChaveOcsp($Id) { $W.Mut += "chave-"; if ($W.Apagar) { return (& $W.Apagar) }; $W.Chave = $null; $true }
function Remove-CertServico($Thumb) { $W.Mut += "cert-" }
function Invoke-Nativo([string]$Exe, [string[]]$A) {
  $rc = 0; $verbo = @($A | Where-Object { @("-setreg", "-SetCATemplates", "-crl", "-revoke", "-submit", "-ping") -ccontains $_ })[0]
  if ($verbo -ne "-ping") { $W.Mut += $verbo }
  switch ($verbo) {
    "-setreg" { if ($W.FalhaSetreg) { $rc = 5 } else { $W.Aia = @($A[2] -split [regex]::Escape('\n')) } }
    "-SetCATemplates" { $m = $A[1].Substring(1); if ($A[1][0] -eq "+") { $W.Modelos = @($m) + $W.Modelos } else { $W.Modelos = @($W.Modelos | Where-Object { $_ -ne $m }) } }
    "-crl" { Publicar-Crl }
    "-revoke" {
      $l = $W.Db | Where-Object { $_.Serial -eq $A[3] }; [IO.File]::WriteAllBytes("$Fix/r.der", $l.Der)
      & openssl x509 -inform DER -in r.der -out r.pem; & openssl ca -config ca.cnf -revoke r.pem 2>$null; $l.Disposicao = 21
    }
    "-submit" {
      & openssl x509 -req -in $A[-2] -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile $W.ExtLeaf -out $A[-1] 2>$null
      $W.Db += Linha 30 (Read-DerArquivo ([IO.File]::ReadAllBytes($A[-1])) "CERTIFICATE").Der 20
    }
  }
  if ($W.Terceiro) { & $W.Terceiro $verbo }
  Obj @{ Rc = $rc; Saida = @("RequestId: 30") }
}
function Rodar([string]$Acao) { $script:Linhas = @(); $W.Mut = @(); if ($Acao -eq "Desfazer") { Invoke-Principal $Acao { Invoke-OcspDesfazer } } else { Invoke-Principal $Acao { Invoke-OcspPasso $Acao } } }
function Ate([string]$Ultima) { foreach ($a in @("Publicar", "Configurar", "Aia", "EmitirTeste", "Revogar")) { if ($a -eq "Aia") { $script:OcspProva = Prova }; $rc = Rodar $a; if ($rc -ne 0) { "FALHA preparo $a rc=$rc :: $($script:Linhas -join ' | ')"; $script:falhou++ }; if ($a -eq $Ultima) { return } } }
function Prova($Campo = "", $Valor = "") { $p = $env:PROVA; $p = $p -replace "medido=\d+", ("medido=" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()); if ($Campo) { $p = $p -replace "$Campo=[^;]+", "$Campo=$Valor" }; $p }
function Caso([string]$Nome, [string]$Acao, [int]$Rc, [string]$Texto, [switch]$Mutou) {
  $r = Rodar $Acao; $sem = @($W.Mut).Count -eq 0
  Confere $Nome ($r -eq $Rc -and ($script:Linhas -join "`n") -match $Texto -and ($Mutou -or $sem)) ("rc=$r mut=" + ($W.Mut -join ",") + " " + ($script:Linhas -join " | "))
}
# --- puras ---
$ca = Ler "ca.der"
Confere "manifesto confere" (@(Test-Manifesto $Dir $selo).Count -eq 0) (Test-Manifesto $Dir $selo)
Confere "manifesto trocado ou ausente recusa" ((Test-Manifesto $Dir $pin) -and (Test-Manifesto $Dir "") -and (Test-Manifesto $Fix $selo))
$copia = Join-Path $raiz "copia"; Copy-Item -Recurse $Dir $copia; Add-Content "$copia/sonda-pki.sh" "#"
Confere "script alterado recusa" (@(Test-Manifesto $copia $selo).Count -eq 1)
[void](& /usr/bin/pwsh -NoProfile -File "$copia/adcs-ocsp-v1.ps1" -ManifestoSha256 $selo); Confere "script alterado nem carrega: rc 2" ($LASTEXITCODE -eq 2) $LASTEXITCODE
Confere "delegado bom" (@(Test-CertOcsp (Ler "resp.der") $ca).Count -eq 0) (Test-CertOcsp (Ler "resp.der") $ca)
Confere "delegado com EKU extra recusa" ((Test-CertOcsp (Ler "eku.der") $ca) -match "EKU")
Confere "delegado de CA impostora recusa" ((Test-CertOcsp (Ler "falso.der") $ca) -match "assinatura")
Confere "folha comum nao e delegado" (Test-CertOcsp (Ler "f9g.der") $ca)
Microsoft.PowerShell.Utility\Start-Sleep 2
Confere "CRL vencida recusa" ((Test-CrlVigente (Ler "velha.der") $ca) -match "vigente")
Confere "CRL da CA impostora recusa" ((Test-CrlVigente (Ler "velha.der") (Ler "imp.der")) -match "assinatura")
Confere "modelo do lab aceito" (@(Test-Modelo (Modelo)).Count -eq 0) (Test-Modelo (Modelo))
foreach ($c in @(@("Enroll a Usuarios Autenticados", (Modelo @(Regra "S-1-5-11" 256 $enroll))), @("todos os direitos estendidos a grupo", (Modelo @(Regra "$dom-515" 256))),
    @("Autoenroll a DC01", (Modelo @(Regra "$dom-1000" 256 $auto))), @("WriteDacl a DC01", (Modelo @(Regra "$dom-1000" 262144))), @("Deny pelo grupo", (Modelo @(Regra "$dom-516" 256 $enroll "Deny"))),
    @("DC01 em Domain Admins", (Modelo @() @("$dom-512"))))) { Confere "modelo recusa: $($c[0])" (@(Test-Modelo $c[1]).Count -ge 1) }
$x = Modelo; $x.Regras = @($x.Regras | Where-Object { $_.Objeto -ne $enroll }); Confere "modelo sem Enroll do DC01 recusa" (Test-Modelo $x)
$x = Modelo; $x.FlagsChave = 16; Confere "modelo com chave exportavel recusa" (Test-Modelo $x)
Confere "chave boa / exportavel / legivel por outro" (@(Test-ChaveOcsp (Chave)).Count -eq 0 -and (Test-ChaveOcsp (Chave $true)) -and (Test-ChaveOcsp (Chave $false @("S-1-5-32-545"))))
$servico = { param($Tipo, $Mascara) $k = Chave; $k.Regras[2].Tipo = $Tipo; $k.Regras[2].Mascara = [long]$Mascara; $k }
foreach ($c in @(@("tambem legivel por Usuarios", (Chave $false @("S-1-5-32-544", "S-1-5-18", $ocspSid, "S-1-5-32-545")), "alem do servico"), @("sem ACE nenhuma", (Chave $false @()), "acesso efetivo"), @("sem ACE do servico", (Chave $false @("S-1-5-18", "S-1-5-32-544")), "acesso efetivo"), @("DACL ausente", (Com (Chave) "AclLida" $false), "mensuravel"),
    @("Deny ao servico", (& $servico "AccessDenied" 0x120089), "Allow simples"), @("servico so com READ_CONTROL", (& $servico "AccessAllowed" 0x20000), "acesso efetivo"), @("SID do servico inativo", (Com (Chave) "SidAtivo" $false), "acesso efetivo"),
    @("outro provedor", (Com (Chave) "Provedor" "KSP de terceiro"), "provedor"), @("chave de usuario", (Com (Chave) "Maquina" $false), "fora da maquina"), @("exportacao nao lida", (Com (Chave) "Exportavel" $null), "exportavel"))) {
  Confere "custodia recusa: $($c[0])" ((@(Test-ChaveOcsp $c[1]) -join "|") -match $c[2]) (Test-ChaveOcsp $c[1])
}
Confere "custodia aceita GENERIC_READ (bit alto do int) e GENERIC_ALL" (@(Test-ChaveOcsp (& $servico "AccessAllowed" -2147483648)).Count -eq 0 -and @(Test-ChaveOcsp (& $servico "AccessAllowed" 0x10000000)).Count -eq 0)
Confere "presenca so com as duas fontes de acordo" (((Join-Presenca $true $true), (Join-Presenca $true $false), (Join-Presenca $false $true), (Join-Presenca $false $false) -join ",") -ceq "presente,inconclusiva,inconclusiva,ausente")
$agora = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
foreach ($c in @(@("thisUpdate depois da medicao", "this", ($agora + 120)), @("medicao no futuro", "medido", ($agora + 60)), @("medicao de mais de 1 h", "medido", ($agora - 3660)), @("nextUpdate vencido", "next", ($agora - 1)), @("tempo com 12 digitos", "next", "999999999999"))) {
  $x = Prova $c[1] $c[2]; if ($c[1] -ne "this") { $x = $x -replace "this=\d+", "this=1000" }; Confere "prova recusa $($c[0])" (Test-Prova $x $f9gSerial $pin) $x
}
Confere "prova de 59 min ainda aceita" ((Test-Prova ((Prova "medido" ($agora - 3540)) -replace "this=\d+", "this=1000") $f9gSerial $pin) -eq "")
Confere "prova com linha a mais recusa" (Test-Prova ((Prova) + "`n") $f9gSerial $pin)
Confere "prova da sonda real aceita" ((Test-Prova (Prova) $f9gSerial $pin) -eq "") (Test-Prova (Prova) $f9gSerial $pin)
foreach ($p in @(@("serial", "01"), @("estado", "good"), @("raiz", ("0" * 64)), @("medido", "1000"), @("this", "9999999999"), @("next", "1000"))) { Confere "prova recusa $($p[0])" (Test-Prova (Prova $p[0] $p[1]) $f9gSerial $pin) }
# --- ciclo inteiro e volta ---
Reset; Caso "Publicar" "Publicar" 0 "PASS\s+FASE" -Mutou
Confere "so o modelo OCSP entrou na CA" ((@($W.Modelos | Sort-Object) -join ",") -ceq "OCSPResponseSigning,User,WebServer" -and ($W.Mut -join ",") -ceq "-SetCATemplates") ($W.Mut -join ",")
Caso "Publicar de novo recusa" "Publicar" 2 "fase"; Caso "AIA fora de ordem recusa" "Aia" 3 "PROVA"
Caso "Configurar" "Configurar" 0 "PASS\s+DELEGADO" -Mutou
Confere "responder com uma CRL base interna" ((@($W.Configs)[0].Crls -join ",") -ceq "http://dc01.delinea.lab/CertEnroll/Delinea%20Lab%20Issuing%20CA.crl")
Caso "AIA sem prova da lin-app01 bloqueia" "Aia" 3 "NAO_MEDIDO PROVA"
$script:OcspProva = Prova "estado" "good"; Caso "AIA com prova good recusa" "Aia" 2 "prova"
$script:OcspProva = Prova; Caso "AIA" "Aia" 0 "PASS\s+FASE" -Mutou
Confere "AIA = anterior + so a URI OCSP; CDP e delta iguais" (($W.Aia -join "|") -ceq (($aia0 + $aiaF + $ocspF) -join "|") -and $W.Cdp.Count -eq 2 -and $W.Delta -eq 0) ($W.Aia -join "|")
Caso "EmitirTeste" "EmitirTeste" 0 "PASS\s+LEAF-URLS" -Mutou; Caso "Revogar" "Revogar" 0 "PASS\s+CRL-DEPOIS" -Mutou
Caso "Desfazer" "Desfazer" 0 "PASS\s+DESFEITO" -Mutou
Confere "tudo no original, chave apagada, delegado revogado" (($W.Aia -join "|") -ceq (($aia0 + $aiaF) -join "|") -and $W.Modelos.Count -eq 2 -and $W.Configs.Count -eq 0 -and $null -eq $W.Chave -and @($W.Db | Where-Object { $_.Disposicao -eq 20 }).Count -eq 0)
Confere "volta: AIA antes do responder, responder antes do modelo" (($W.Mut -join ",") -ceq "-setreg,restart-ca,-revoke,chave-,cert-,config-,restart-ocsp,-SetCATemplates,-crl") ($W.Mut -join ",")
Caso "depois de desfeito nada reaplica" "Publicar" 2 "fase"; Caso "nem desfaz de novo" "Desfazer" 2 "nada a desfazer"
# --- recusas antes da 1a escrita ---
foreach ($c in @(
    @("trava: delta religada", { $W.Delta = 1 }, 2, "F-9g"), @("modelo ja publicado", { $W.Modelos += "OCSPResponseSigning" }, 2, "ja"),
    @("config alheia no responder", { $W.Configs = @(Obj @{ Id = "outra"; CaSha = "x"; Erro = 0; Cert = $null }) }, 2, "responder"),
    @("ACL da pasta de trabalho com terceiro", { $W.AclEm = $Dir; $W.Acl = Acl "S-1-5-32-544" @("S-1-5-11") }, 2, "acesso concedido"), @("dono estranho no estado F-9g", { $W.AclEm = $script:ArqF9g; $W.Acl = Acl "$dom-1105" }, 2, "dono"),
    @("Enroll amplo no modelo", { $W.Modelo = Modelo @(Regra "S-1-5-11" 256 $enroll) }, 2, "Enroll"), @("responder ausente", { $W.Pronto = @("sem app ocsp") }, 2, "sem app"),
    @("folha F-9g nao revogada", { $W.Db[0].Disposicao = 20 }, 2, "F-9g"), @("AIA com URL alheia", { $W.Aia += "32:http://evil.example/ocsp" }, 2, "URL web"),
    @("URI OCSP ja no AIA", { $W.Aia += $ocspF }, 2, "AIA ja"), @("CRL vencida", { Copy-Item "$Fix/velha.der" "$CE/$nomeCrl" }, 2, "vigente"),
    @("CRT HTTP fora do pin", { Copy-Item "$Fix/imp.der" "$CE/dc01.delinea.lab_Delinea Lab Issuing CA.crt" }, 2, "HTTP-CRT"),
    @("janela nao confirmada", { $script:OcspJanela = $false }, 3, "JANELA"))) { Reset; & $c[1]; Caso "recusa: $($c[0])" "Publicar" $c[2] $c[3] }
Reset; Ate "Publicar"; $W.Modelos += "Outro"; Caso "modelo de terceiro entre passos recusa" "Configurar" 2 "terceiro"
Reset; $trava = [IO.File]::Open($script:OcspTrava, "OpenOrCreate", "ReadWrite", "None"); Caso "outra execucao em curso recusa" "Publicar" 2 "trava"; $trava.Dispose()
Reset; Ate "Configurar"; $script:OcspProva = Prova; (Get-Content -Raw $script:ArqEstado).Replace("dc01.delinea.lab/ocsp", "evil.example/ocsp") | Set-Content $script:ArqEstado; Caso "estado adulterado recusa" "Aia" 2 "alvo recalculado"
# --- falha parcial: para, nao repete, e o desfazer volta ---
Reset; $W.Terceiro = { $W.AclEm = $script:Pasta; $W.Acl = Acl "$dom-1105" }; Caso "ACL da pasta de estado muda no meio: para" "Publicar" 1 "dono" -Mutou
Reset; Ate "Publicar"; $W.AclEm = $Dir; $W.Acl = Acl "$dom-1105"; Caso "desfazer com pasta de trabalho aberta recusa" "Desfazer" 2 "dono"
Reset; Ate "Configurar"; $script:OcspProva = Prova; $W.FalhaSetreg = $true; Caso "setreg falho para em 1" "Aia" 1 "FAIL" -Mutou
$W.FalhaSetreg = $false; Caso "parcial nao repete" "Aia" 2 "fase"; Caso "parcial desfaz" "Desfazer" 0 "DESFEITO" -Mutou
Reset; Ate "Publicar"; $W.Resp = "eku"; $W.Chave = Chave -De "eku"; Caso "delegado com EKU extra para" "Configurar" 1 "EKU" -Mutou; Caso "e desfaz" "Desfazer" 0 "DESFEITO" -Mutou
Reset; Ate "Publicar"; $W.Chave = $null; Caso "chave nao lida bloqueia em 3" "Configurar" 3 "NAO_MEDIDO CHAVE" -Mutou; $script:OcspProva = Prova; Caso "e nao avanca" "Aia" 2 "fase"
Reset; Ate "Aia"; $W.Chave = $null; Caso "desfazer sem achar a chave para em 3" "Desfazer" 3 "NAO_MEDIDO CHAVE" -Mutou; Confere "so o AIA voltou: nada revogado nem removido, fase aberta" (($W.Mut -join ",") -ceq "-setreg,restart-ca" -and @($W.Configs).Count -eq 1 -and $W.Modelos.Count -eq 3 -and (Read-Estado).fase -ceq "desfazendo") "fase=$((Read-Estado).fase) mut=$($W.Mut -join ",")"
Caso "segunda volta para igual, sem recusar" "Desfazer" 3 "NAO_MEDIDO CHAVE" -Mutou; $W.Chave = Chave; Caso "chave achada: desfazer termina" "Desfazer" 0 "DESFEITO" -Mutou; Confere "e na ordem" (($W.Mut -join ",") -ceq "restart-ca,-revoke,chave-,cert-,config-,restart-ocsp,-SetCATemplates,-crl") ($W.Mut -join ",")
Reset; Ate "Configurar"; $script:OcspProva = Prova; $W.Terceiro = { throw "queda" }; Caso "queda entre a escrita e a releitura para" "Aia" 1 "EXCECAO" -Mutou; $W.Terceiro = $null; Caso "e o diario deixa desfazer" "Desfazer" 0 "DESFEITO" -Mutou
Reset; Ate "Configurar"; $script:OcspProva = Prova; $W.Terceiro = { $W.Modelos += "Outro" }; Caso "terceiro durante o passo: nao conclui" "Aia" 1 "terceiro" -Mutou
Reset; Ate "Aia"; $W.ExtLeaf = "f9g.ext"; Caso "folha sem a URI OCSP para" "EmitirTeste" 1 "URI OCSP" -Mutou
Reset; Ate "EmitirTeste"; $W.Db[-1].CertSha256 = "00"; Caso "folha trocada no banco nao e revogada" "Revogar" 1 "REVOGA" -Mutou; Confere "sem -revoke" ($W.Mut.Count -eq 0) ($W.Mut -join ",")
Reset; Ate "Publicar"; $W.Chave = Chave $true; Caso "chave exportavel para" "Configurar" 1 "export" -Mutou
Reset; Ate "Aia"; $W.Db += Linha 40 (Ler "viva.der") 20; Caso "folha alheia viva: servico fica" "Desfazer" 1 "FOLHAS" -Mutou
Confere "AIA voltou primeiro e o responder segue" (($W.Aia -join "|") -ceq (($aia0 + $aiaF) -join "|") -and @($W.Configs).Count -eq 1 -and $W.Modelos.Count -eq 3)
$W.Db[-1].Disposicao = 21; Caso "folha tratada: desfazer termina" "Desfazer" 0 "DESFEITO" -Mutou
Reset; Ate "Aia"; $W.Aia += "2:C:\x\%3.crt"; Caso "AIA de terceiro: desfazer nao sobrescreve" "Desfazer" 2 "terceiro"
Reset; Ate "Configurar"; $W.Configs[0].CaSha = "outra"; Caso "config trocada: desfazer nao apaga" "Desfazer" 2 "terceiro"
Reset; Ate "Aia"; $W.Terceiro = { param($v) if ($v -eq "-SetCATemplates") { $W.Aia += "2:C:\x\%3.crt" } }; Caso "terceiro no meio da volta: nao declara desfeito" "Desfazer" 1 "FAIL" -Mutou; $W.Terceiro = $null; $W.Aia = $aia0 + $aiaF; Caso "chave ja apagada: a volta retoma e termina" "Desfazer" 0 "DESFEITO" -Mutou
# --- parecer CISO 8077604273: destruicao provada, custodia e identidade revalidadas, frescor ---
function Mut { $W.Mut -join "," }
function Parado([string]$Nome, [string]$Esperado) { Confere "$Nome" ((Mut) -ceq $Esperado -and @($W.Configs).Count -eq 1 -and $W.Modelos.Count -eq 3 -and (Read-Estado).fase -ceq "desfazendo") "mut=$(Mut) fase=$((Read-Estado).fase)" }
Reset; Ate "Configurar"; $W.Vez = 0; $W.Ler = { if (++$W.Vez -eq 1) { $W.Chave } }; $W.Apagar = { }; $W.Presenca = { if ($W.Vez -eq 1) { $W.Vez = 2; "presente" } }
Caso "chave lida so na 1a consulta e exclusao sem efeito: para em 3" "Desfazer" 3 "sem confirmacao" -Mutou; Parado "configuracao e modelo ficam" "-revoke,chave-"
Reset; Ate "Configurar"; $W.Apagar = { throw "provedor recusou" }; Caso "exclusao que lanca para em 3" "Desfazer" 3 "sem confirmacao" -Mutou; Parado "idem, exclusao que lanca" "-revoke,chave-"
Reset; Ate "Configurar"; $W.Apagar = { $true }; Caso "exclusao diz sim e a chave fica: FAIL" "Desfazer" 1 "ainda presente" -Mutou; Parado "idem, chave que fica" "-revoke,chave-"
$W.Apagar = $null; Caso "na volta seguinte apaga de novo e termina" "Desfazer" 0 "DESFEITO" -Mutou; Confere "com nova exclusao" ((Mut) -ceq "chave-,cert-,config-,restart-ocsp,-SetCATemplates,-crl") (Mut)
Reset; Ate "Configurar"; $W.Vez = 0; $W.Presenca = { if (++$W.Vez -eq 1) { "presente" } else { throw "provedor fora" } }; Caso "ausencia inconclusiva para em 3" "Desfazer" 3 "nao confirmada" -Mutou; Parado "idem, ausencia inconclusiva" "-revoke,chave-"
$W.Presenca = $null; foreach ($x in $W.Configs) { $x.Cert = $null }; Caso "exclusao ja confirmada: so falta a ausencia, termina" "Desfazer" 0 "DESFEITO" -Mutou; Confere "sem apagar de novo" ((Mut) -ceq "cert-,config-,restart-ocsp,-SetCATemplates,-crl") (Mut)
Reset; Ate "Configurar"; $W.Presenca = { "ausente" }; Caso "provedor que nao ve a chave antes: para em 3" "Desfazer" 3 "nao confirmada no provedor" -Mutou; Parado "nada revogado" ""
Reset; Ate "Configurar"; $W.Ler = { $W.Chave; throw "outra copia ilegivel" }; Caso "leitura parcial nao conta" "Desfazer" 3 "nao localizada" -Mutou
$W.Ler = { $W.Chave; Com (Chave) "Nome" "te-outra" }; Caso "copias com chaves diferentes nao contam" "Desfazer" 3 "nao localizada" -Mutou; Parado "nada revogado com leitura ambigua" ""
foreach ($c in @(@("sem ACE", { Chave $false @() }, "acesso efetivo"), @("de outro certificado", { Chave -De "eku" }, "sem vinculo"), @("sem identificador no provedor", { Com (Chave) "Arquivo" $null }, "difere"))) { Reset; Ate "Publicar"; $W.Chave = & $c[1]; Caso "Configurar com chave $($c[0]) para" "Configurar" 1 $c[2] -Mutou }
Reset; $W.Db += Linha 19 (Ler "resp.der") 20; Ate "Publicar"; Caso "delegado que ja existia nao e adotado" "Configurar" 1 "neste ciclo" -Mutou; Caso "e o desfazer nao presume autoria" "Desfazer" 2 "nao e o vinculado"
Reset; Ate "Publicar"; $W.ForaDoBanco = $true; Caso "delegado que a CA nao tem no banco nao e adotado" "Configurar" 1 "neste ciclo" -Mutou
Reset; Ate "Publicar"; $W.Resp = "falso"; $W.Chave = Chave -De "falso"; Caso "delegado de CA impostora para" "Configurar" 1 "assinatura" -Mutou
Reset; Ate "Configurar"; (Get-Content -Raw $script:ArqEstado) -replace '"delegados": \[\]', '"delegados": ["x"]' | Set-Content $script:ArqEstado; Caso "lista de delegados ilegivel recusa" "Desfazer" 2 "delegados anteriores"
$trocas = @(@("chave exportavel", { $W.Chave = Chave $true }, "export"), @("chave sem ACE", { $W.Chave = Chave $false @() }, "acesso efetivo"), @("chave nao lida", { $W.Chave = $null }, "nao medida"), @("outra chave no mesmo certificado", { $W.Chave = Com (Chave) "Nome" "te-outra" }, "difere"),
  @("outro arquivo de chave", { $W.Chave = Com (Chave) "Arquivo" "arq-outra" }, "difere"), @("publica trocada", { $W.Chave = Com (Chave) "Publica" "00" }, "difere"), @("provedor trocado", { $W.Chave = Com (Chave) "Provedor" "KSP de terceiro" }, "difere"),
  @("certificado trocado", { $W.Configs[0].Cert = Ler "eku.der" }, "nao e o vinculado"), @("certificado sumido", { $W.Configs[0].Cert = $null }, "sem o certificado"),
  @("responder em erro", { $W.Configs[0].Erro = 5 }, "erro 5"), @("thisUpdate futuro", { $script:OcspProva = Prova "this" ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 120) }, "futura"))
foreach ($c in $trocas) {
  Reset; Ate "Configurar"; $script:OcspProva = Prova; & $c[1]; Caso "AIA recusa: $($c[0])" "Aia" 2 $c[2]
  Reset; Ate "Configurar"; $script:OcspProva = Prova; $W.NoHttp = $c[1]; Caso "AIA revalida antes de gravar: $($c[0])" "Aia" 1 "REVALIDA.*$($c[2])" -Mutou; Confere "sem -setreg nem restart" ($W.Mut.Count -eq 0) (Mut)
}
foreach ($c in $trocas[0, 3, 7]) { Reset; Ate "Aia"; & $c[1]; Caso "EmitirTeste recusa: $($c[0])" "EmitirTeste" 2 $c[2]; Reset; Ate "EmitirTeste"; & $c[1]; Caso "Revogar recusa: $($c[0])" "Revogar" 2 $c[2] }
Reset; Ate "Configurar"; $W.Configs[0].Cert = Ler "eku.der"; Caso "certificado trocado: desfazer nao remove" "Desfazer" 2 "nao e o vinculado"
foreach ($c in $trocas[3, 4, 5, 6]) { Reset; Ate "Configurar"; & $c[1]; Caso "desfazer nao apaga: $($c[0])" "Desfazer" 1 "difere" -Mutou; Parado "nada revogado: $($c[0])" "" }
Reset; Ate "Aia"; $W.Terceiro = { param($v) if ($v -eq "-setreg") { $W.Configs[0].Cert = Ler "eku.der" } }; Caso "certificado trocado durante a volta do AIA: para" "Desfazer" 1 "nada removido" -Mutou; Parado "so o AIA voltou" "-setreg,restart-ca"
Reset; Ate "Configurar"; $W.Terceiro = { param($v) if ($v -eq "-revoke") { $W.Configs[0].Cert = Ler "eku.der" } }; Caso "certificado trocado depois da chave: configuracao fica" "Desfazer" 1 "nada removido" -Mutou; Parado "sem config-" "-revoke,chave-,cert-"
Reset; Ate "Publicar"; $W.Chave = $null; [void](Rodar "Configurar"); $W.Chave = Chave $true; Caso "chave lida so depois, publica do certificado do diario: desfaz mesmo exportavel" "Desfazer" 0 "DESFEITO" -Mutou
Reset; Ate "Publicar"; $W.Chave = $null; [void](Rodar "Configurar"); $W.Chave = Chave -De "eku"; Caso "chave alheia lida depois nao entra no diario" "Desfazer" 1 "sem vinculo" -Mutou; $W.Chave = Chave; Caso "e a chave certa ainda desfaz" "Desfazer" 0 "DESFEITO" -Mutou
Reset; Ate "Configurar"; $W.Db += Linha 41 (Ler "eku.der") 20; Caso "outro delegado vivo do ciclo conta como alheio" "Desfazer" 1 "FOLHAS" -Mutou
Reset; $W.Db += Linha 18 (Ler "eku.der") 20; Ate "Configurar"; Caso "delegado anterior ao ciclo nao trava a volta" "Desfazer" 0 "DESFEITO" -Mutou; Confere "nem e revogado" ($W.Db[1].Disposicao -eq 20)
# --- parecer CISO 8079045017: copias da chave que divergem, nas duas ordens ---
$regra = { param($Campo, $Valor) $k = Chave; $k.Regras[2].$Campo = $Valor; $k }
foreach ($c in @(@("provedor", { Com (Chave) "Provedor" "outro" }), @("nome", { Com (Chave) "Nome" "TE-resp" }), @("nome por caractere invisivel", { Com (Chave) "Nome" "te-resp$([char]0x200B)" }), @("arquivo", { Com (Chave) "Arquivo" "arq-outra" }), @("publica", { Com (Chave) "Publica" "00" }), @("escopo de maquina", { Com (Chave) "Maquina" $false }),
    @("exportacao", { Chave $true }), @("leitura da DACL", { Com (Chave) "AclLida" $false }), @("SID do servico", { Com (Chave) "SidServico" "S-1-5-80-1" }), @("SID ativo", { Com (Chave) "SidAtivo" $false }), @("regra a mais", { Chave $false @("S-1-5-32-544", "S-1-5-18", $ocspSid, "S-1-5-32-545") }),
    @("SID de regra", { & $regra "Sid" "S-1-5-32-545" }), @("tipo de regra", { & $regra "Tipo" "AccessDenied" }), @("mascara de regra", { & $regra "Mascara" ([long]0x20000) }))) {
  Reset; $W.Ler = { Chave; & $c[1] }; $a = Get-ChaveLida "x"; $W.Ler = { & $c[1]; Chave }; $b = Get-ChaveLida "x"
  Confere "copias que divergem em $($c[0]): nenhuma e escolhida" ($null -eq $a -and $null -eq $b) "boa antes: $($null -ne $a); boa depois: $($null -ne $b)"
}
foreach ($exp in $false, $true) {
  foreach ($c in @(@("depois", { $W.Chave; Com (Chave $exp) "Provedor" "outro" }), @("antes", { Com (Chave $exp) "Provedor" "outro"; $W.Chave }))) {
    $q = "copia de outro provedor $($c[0]) da boa, exportavel=$exp"
    Reset; Ate "Publicar"; $W.Ler = $c[1]; Caso "Configurar para: $q" "Configurar" 3 "2 copias do delegado divergem[\s\S]*NAO_MEDIDO CHAVE" -Mutou; Confere "e nada entra no diario: $q" ($null -eq (Read-Estado).ocsp.chave -and (Read-Estado).fase -ceq "configurando")
    Reset; Ate "Configurar"; $script:OcspProva = Prova; $W.Ler = $c[1]; Caso "Aia recusa: $q" "Aia" 2 "nao medida"
    Reset; Ate "Configurar"; $script:OcspProva = Prova; $W.NoHttp = { $W.Ler = $c[1] }; Caso "Aia revalida antes de gravar: $q" "Aia" 1 "REVALIDA.*nao medida" -Mutou; Confere "sem -setreg nem restart: $q" ($W.Mut.Count -eq 0) (Mut)
    Reset; Ate "Configurar"; $W.Ler = $c[1]; Caso "Desfazer para: $q" "Desfazer" 3 "NAO_MEDIDO CHAVE" -Mutou; Parado "nada revogado nem apagado: $q" ""
  }
}
$W.Ler = $null; Caso "resolvida a ambiguidade, a volta termina" "Desfazer" 0 "DESFEITO" -Mutou
Reset; $W.Ler = { if ($W.Chave) { $W.Chave; Chave } }; Ate "Revogar"; Caso "controle positivo: duas copias iguais nao param nenhum passo" "Desfazer" 0 "DESFEITO" -Mutou; Confere "e a chave foi apagada" ($null -eq $W.Chave)
Confere "saida sem caminho, DN ou URL" ($script:Vaza.Count -eq 0) ($script:Vaza -join " | ")
"# testes=$n falhas=$falhou"; if ($falhou) { exit 1 }
