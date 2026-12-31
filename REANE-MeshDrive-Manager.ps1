<#
.SYNOPSIS
    REANE MeshDrive Manager v3.1 — Enterprise ZTNA SMB3 Drive & Troubleshooter
.DESCRIPTION
    Официальный подписанный REANE Trust мастер управления сетевыми дисками REANE MeshNet:
    - Современный интерфейс WPF с переключением светлой и тёмной темы (сохраняется в профиле)
    - Встроенная проверка актуальности версии через публичный реестр REANE Trust (VRF-SW-MD2026)
    - Выбор любой свободной буквы диска (D:..Z:) и красивая метка тома в Проводнике
    - Подключение, переподключение («красный крест») и полное удаление диска без хвостов
    - 8-шаговый Мастер решения проблем (NetBird wt0, DNS, TCP 445, SMB3, Error 67/85/1219)
    - Подготовка Windows (REANE Root CA, EnableLinkedConnections, Zero-Trust Firewall, Авто-переподключение)
    - Хранение пароля исключительно в Windows Credential Manager (DPAPI) — Zero-Plaintext
.NOTES
    Publisher: REANE Official Release Signer (REANE Ecosystem Trust Root CA)
    Artifact:  VRF-SW-MD2026
    Verify:    https://trust.reane.com.ua/releases.html
#>
[CmdletBinding()]
param(
    [switch]$CLI,
    [ValidateSet("Auto","Connect","Reconnect","Remove","Diagnose","PrepareWindows","VerifyTrust","CheckUpdate")]
    [string]$Action = "Auto",
    [string]$DriveLetter = 'Z',
    [string]$ShareName = "",
    [string]$Username = "",
    [switch]$Quiet,
    [switch]$ElevatedPrep,
    [switch]$SkipAutoTask
)

#region REANE Trust Self-Verification & Anti-Tamper Guard
function Invoke-ReaneTrustSelfCheck {
    param([string]$ScriptFile)
    if ([string]::IsNullOrWhiteSpace($ScriptFile) -or (-not (Test-Path -LiteralPath $ScriptFile))) { return }
    $signerThumb = '42AE337126B66622E972AB9C1821848B9A90219A'
    $rootThumb   = '11E7E4087D771BE3FF4582C8E8045680A966ABDB'
    $aid         = 'VRF-SW-MD2026'
    $relUrl      = 'https://trust.reane.com.ua/releases.html?app=meshdrive-manager'
    $offlineOnly = $false
    $actualSha   = (Get-FileHash -LiteralPath $ScriptFile -Algorithm SHA256).Hash.ToLowerInvariant()

    function Fail-ReaneSelf([string]$hdr, [string]$why) {
        Write-Host ""
        Write-Host "======================================================================" -ForegroundColor Red
        Write-Host "  [!] $hdr" -ForegroundColor Red
        Write-Host "======================================================================" -ForegroundColor Red
        Write-Host "  Файл:        $(Split-Path -Leaf $ScriptFile) ($aid)" -ForegroundColor Yellow
        Write-Host "  Причина:     $why" -ForegroundColor White
        Write-Host "  SHA-256:     $actualSha" -ForegroundColor Magenta
        Write-Host "  Если вы изменили открытый исходный код (MIT), хеш и подпись сняты." -ForegroundColor Gray
        Write-Host "  Официальный подписанный оригинал: $relUrl" -ForegroundColor Cyan
        Write-Host "======================================================================" -ForegroundColor Red
        try { Read-Host "Нажмите Enter для выхода" } catch {}
        exit 99
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $ScriptFile
    if ($sig.Status -eq 'NotSigned') {
        Fail-ReaneSelf 'ОТСУТСТВУЕТ ЦИФРОВАЯ ПОДПИСЬ REANE TRUST!' 'Скрипт не подписан (Status: NotSigned). Возможно, файл был изменён или сохранён без блока подписи.'
    }
    if ($sig.Status -eq 'HashMismatch') {
        Fail-ReaneSelf 'ОБНАРУЖЕНА МОДИФИКАЦИЯ СКРИПТА (HashMismatch)!' 'Цифровая подпись Authenticode НАРУШЕНА — содержимое файла изменено и не соответствует официальному релизу REANE Trust.'
    }
    if ($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint.ToUpperInvariant() -ne $signerThumb) {
        Fail-ReaneSelf 'НЕДОВЕРЕННАЯ ПОДПИСЬ!' 'Цифровая подпись не принадлежит REANE Official Release Signer.'
    }

    $hasRoot = $false
    foreach ($sp in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
        try {
            if (Get-ChildItem -Path $sp -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $rootThumb }) { $hasRoot = $true; break }
        } catch {}
    }
    if ((-not $hasRoot) -or ($sig.Status -ne 'Valid')) {
        Write-Host ""
        Write-Host "[!] Подпись REANE Official Release Signer подтверждена, но на ПК не установлен REANE Ecosystem Trust Root CA." -ForegroundColor Yellow
        $ans = ''
        try { $ans = Read-Host "Установить корневой сертификат REANE Root CA сейчас? [Y/n] (Enter = Да)" } catch {}
        if ([string]::IsNullOrWhiteSpace($ans) -or $ans.Trim() -match '^(y|yes|д|да|т|так)$') {
            $cer = Join-Path (Split-Path -Parent $ScriptFile) 'REANE-Root-CA.cer'
            if ((-not (Test-Path -LiteralPath $cer)) -and (-not $offlineOnly)) {
                try {
                    $cer = Join-Path $env:TEMP 'REANE-Root-CA.cer'
                    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
                    Invoke-WebRequest -Uri 'https://trust.reane.com.ua/install/reane-root-ca.der' -OutFile $cer -UseBasicParsing -TimeoutSec 5
                } catch {}
            }
            if (Test-Path -LiteralPath $cer) {
                try {
                    $co = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cer)
                    if ($co.Thumbprint.ToUpperInvariant() -eq $rootThumb) {
                        & certutil.exe -user -f -addstore Root $cer | Out-Null
                    }
                } catch {}
            }
        }
    }

    if (-not $offlineOnly) {
        try {
            try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
            $res = Invoke-RestMethod -Uri ("https://trust.reane.com.ua/api/verification/ecosystem/software/verify?sha256=$actualSha&artifact_id=$aid") -Method Get -TimeoutSec 3 -ErrorAction Stop
            if (($null -ne $res.PSObject.Properties['status']) -and ($res.status -eq 'REVOKED')) {
                Fail-ReaneSelf 'РЕЛИЗ ОТОЗВАН (REVOKED)!' 'Данная версия отозвана службой безопасности REANE Trust.'
            }
            if (($null -ne $res.PSObject.Properties['verified']) -and (-not [bool]$res.verified)) {
                Fail-ReaneSelf 'ХЕШ НЕ СООТВЕТСТВУЕТ РЕЕСТРУ REANE TRUST!' 'Контрольная сумма файла не найдена среди официальных релизов (файл модифицирован).'
            }
        } catch {}
    }
}
Invoke-ReaneTrustSelfCheck -ScriptFile $PSCommandPath
#endregion


Set-StrictMode -Version 2.0
$ErrorActionPreference = "Continue"

# --- Pre-configured Share Metadata (Zero-Plaintext: password is NEVER embedded!) ---
$Script:Cfg = @{
    ShareName       = 'reane_share'
    Username        = 'psmb_user'
    PrimaryHost     = 'mail.mesh.server'
    FallbackIP      = '100.76.152.134'
    PreferredDrive  = ('Z').TrimEnd(':').ToUpper()
    PortalUrl       = 'https://meshnet.reane.com.ua'
    TrustUrl        = 'https://trust.reane.com.ua'
    SupportUrl      = 'https://support.reane.com.ua'
    GeneratedUtc    = '2026-12-25 07:55 UTC'
    Version         = "3.1.0"
    ArtifactId      = "VRF-SW-MD2026"
    UpdateApiUrl    = "https://trust.reane.com.ua/api/verification/ecosystem/software/verify?artifact_id=VRF-SW-MD2026"
    ReleasesPageUrl = "https://trust.reane.com.ua/releases.html"
    RootCaUrl       = "https://trust.reane.com.ua/crl/reane-root.pem"
    RootCaSubject   = "REANE Ecosystem Trust Root CA"
}

if ($ShareName -and ($ShareName.Trim() -match '^[A-Za-z0-9._-]{1,64}$')) { $Script:Cfg.ShareName = $ShareName.Trim() }
if ($Username  -and ($Username.Trim()  -match '^[A-Za-z0-9._-]{1,64}$')) { $Script:Cfg.Username  = $Username.Trim() }
if ($DriveLetter) {
    $dlClean = $DriveLetter.Trim().TrimEnd(':').ToUpper()
    if ($dlClean -match '^[D-Z]$') { $Script:Cfg.PreferredDrive = $dlClean }
}

$Script:TaskName = "REANE-MeshDrive-AutoReconnect-$($Script:Cfg.ShareName)"

# ==============================================================================
# 1. CORE DIAGNOSTICS, CREDENTIAL VAULT & SMB3 ENGINE
# ==============================================================================

function Test-ReaneIsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Test-ReaneTcpPort {
    param([string]$TargetHost, [int]$Port = 445, [int]$TimeoutMs = 2500)
    $tcp = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($TargetHost, $Port, $null, $null)
        $wait = $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $wait) { return $false }
        $tcp.EndConnect($ar) | Out-Null
        return $true
    } catch {
        return $false
    } finally {
        if ($tcp) { try { $tcp.Close() } catch {} }
    }
}

function Test-ReaneMeshDriveUpdate {
    $curVer = $Script:Cfg.Version
    $res = [ordered]@{
        Ok              = $false
        CurrentVersion  = $curVer
        LatestVersion   = $curVer
        UpdateAvailable = $false
        Verified        = $false
        Status          = "UNKNOWN"
        ArtifactId      = $Script:Cfg.ArtifactId
        RemoteSha256    = ""
        Description     = ""
        DownloadUrl     = $Script:Cfg.ReleasesPageUrl
        Message         = ""
    }
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
        $wc = New-Object System.Net.WebClient
        $wc.Encoding = [System.Text.Encoding]::UTF8
        $wc.Headers.Add("Accept", "application/json")
        $wc.Headers.Add("User-Agent", "REANE-MeshDrive/$curVer")
        $rawJson = $wc.DownloadString($Script:Cfg.UpdateApiUrl)
        $resp = $rawJson | ConvertFrom-Json
        $getP = {
            param($obj, $name, $def = "")
            if ($obj -and $obj.PSObject.Properties[$name] -and $null -ne $obj.$name) { return $obj.$name }
            return $def
        }
        $st     = [string](& $getP $resp "status" "UNKNOWN")
        $ver    = [string](& $getP $resp "version" $curVer)
        $sha    = [string](& $getP $resp "sha256" "")
        $desc   = [string](& $getP $resp "description" "")
        $dl     = [string](& $getP $resp "download_url" "")
        $verOk  = [bool](& $getP $resp "verified" $false)
        if ($dl -and $dl.StartsWith("/")) { $dl = $Script:Cfg.TrustUrl.TrimEnd("/") + $dl }
        if (-not $dl) { $dl = $Script:Cfg.ReleasesPageUrl }

        $res.Ok           = $true
        $res.Status       = $st
        $res.Verified     = $verOk
        $res.LatestVersion = if ($ver) { $ver } else { $curVer }
        $res.RemoteSha256 = $sha
        $res.Description  = $desc
        $res.DownloadUrl  = $dl

        $isNewer = $false
        try {
            $vCur = [version]$curVer
            $vRem = [version]$res.LatestVersion
            if ($vRem -gt $vCur) { $isNewer = $true }
        } catch {
            if ($res.LatestVersion -and ($res.LatestVersion -ne $curVer)) { $isNewer = $true }
        }
        $res.UpdateAvailable = $isNewer

        if ($st -eq "REVOKED") {
            $res.Message = "ВНИМАНИЕ: релиз $($res.ArtifactId) отозван издателем REANE Trust! Скачайте свежий пакет на $($Script:Cfg.PortalUrl)."
        } elseif (-not $verOk) {
            $res.Message = "Релиз $($res.ArtifactId) пока не подтверждён в реестре REANE Trust (статус: $st)."
        } elseif ($isNewer) {
            $res.Message = "Доступна новая официальная версия v$($res.LatestVersion) (текущая: v$curVer) · Подтверждено REANE Trust ($($res.ArtifactId))."
        } else {
            $res.Message = "Установлена актуальная версия v$curVer · Подтверждено REANE Trust ($($res.ArtifactId), статус: $st)."
        }
    } catch {
        $res.Message = "Не удалось связаться с REANE Trust: $($_.Exception.Message)"
    }
    return $res
}

function Get-ReaneSavedTheme {
    try {
        $p = "HKCU:\Software\REANE\MeshDrive"
        if (Test-Path $p) {
            $v = Get-ItemProperty -Path $p -Name "Theme" -ErrorAction SilentlyContinue
            if ($v -and $v.PSObject.Properties["Theme"] -and ($v.Theme -eq "Dark" -or $v.Theme -eq "Light")) {
                return [string]$v.Theme
            }
        }
    } catch {}
    return "Light"
}

function Save-ReaneTheme {
    param([string]$ThemeName)
    try {
        $p = "HKCU:\Software\REANE\MeshDrive"
        if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
        Set-ItemProperty -Path $p -Name "Theme" -Value $ThemeName -Type String -Force -ErrorAction SilentlyContinue
    } catch {}
}

function Get-ReaneTrustInfo {
    $res = [ordered]@{
        Status        = "Unknown"
        IsValid       = $false
        IsReaneSigner = $false
        Signer        = "—"
        Issuer        = "—"
        Thumbprint    = "—"
        Timestamp     = "—"
        Sha256        = "—"
        FilePath      = $PSCommandPath
    }
    if (-not $PSCommandPath -or -not (Test-Path -LiteralPath $PSCommandPath)) { return $res }
    try {
        $h = Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256 -ErrorAction SilentlyContinue
        if ($h) { $res.Sha256 = $h.Hash.ToLower() }
    } catch {}
    try {
        $sig = Get-AuthenticodeSignature -FilePath $PSCommandPath -ErrorAction Stop
        $res.Status = [string]$sig.Status
        $res.IsValid = ($sig.Status -eq "Valid")
        if ($sig.SignerCertificate) {
            $res.Signer = $sig.SignerCertificate.Subject
            $res.Issuer = $sig.SignerCertificate.Issuer
            $res.Thumbprint = $sig.SignerCertificate.Thumbprint
            if ($res.Signer -like "*REANE Official Release Signer*") { $res.IsReaneSigner = $true }
        }
        if ($sig.TimeStamperCertificate) {
            $res.Timestamp = $sig.TimeStamperCertificate.Subject
        }
    } catch {
        $res.Status = "Error: $($_.Exception.Message)"
    }
    return $res
}

function Get-ReaneNetBirdStatus {
    $res = [ordered]@{
        Installed    = $false
        ServiceState = "Не найдена"
        Wt0Ip        = ""
        Wt0Up        = $false
        PeerOnline   = $false
        PeerSummary  = ""
        CliPath      = ""
    }
    $candidates = @(
        "$env:ProgramFiles\NetBird\netbird.exe",
        "${env:ProgramFiles(x86)}\NetBird\netbird.exe",
        "$env:LOCALAPPDATA\NetBird\netbird.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            $res.Installed = $true
            $res.CliPath = $c
            break
        }
    }
    $svc = Get-Service -Name "NetBird*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc) { $res.ServiceState = [string]$svc.Status; $res.Installed = $true }

    try {
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
            $_.IPAddress -like "100.76.*" -or $_.InterfaceAlias -like "*wt*" -or $_.InterfaceAlias -like "*netbird*"
        }
        $first = $ips | Select-Object -First 1
        if ($first) {
            $res.Wt0Ip = $first.IPAddress
            $res.Wt0Up = $true
        }
    } catch {}

    if ($res.CliPath) {
        try {
            $out = & $res.CliPath status 2>&1 | Out-String
            if ($out -match "Management:\s*Connected") { $res.PeerSummary = "Management: Connected" }
            if ($out -match "mail\.mesh\.server" -or $out -match "100\.76\.152\.134") { $res.PeerOnline = $true }
        } catch {}
    }
    return $res
}

function Resolve-ReaneSmbTarget {
    param([switch]$AllowFlushDns)
    $primary = $Script:Cfg.PrimaryHost
    $fallback = $Script:Cfg.FallbackIP
    $dnsIp = ""
    try {
        $r = Resolve-DnsName -Name $primary -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
        if ($r) { $dnsIp = $r.IPAddress }
    } catch {}

    if (-not $dnsIp -and $AllowFlushDns) {
        try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}
        try { & ipconfig.exe /flushdns | Out-Null } catch {}
        try {
            $r2 = Resolve-DnsName -Name $primary -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
            if ($r2) { $dnsIp = $r2.IPAddress }
        } catch {}
    }

    $portPrimary = $false
    if ($dnsIp) { $portPrimary = Test-ReaneTcpPort -TargetHost $primary -Port 445 -TimeoutMs 2500 }
    if ($portPrimary) {
        return [ordered]@{ Reachable = $true; TargetHost = $primary; ResolvedIp = $dnsIp; UsedFallback = $false; DnsOk = $true }
    }

    $portFallback = Test-ReaneTcpPort -TargetHost $fallback -Port 445 -TimeoutMs 2500
    if ($portFallback) {
        return [ordered]@{ Reachable = $true; TargetHost = $fallback; ResolvedIp = $fallback; UsedFallback = $true; DnsOk = [bool]$dnsIp }
    }

    return [ordered]@{ Reachable = $false; TargetHost = $primary; ResolvedIp = $dnsIp; UsedFallback = $false; DnsOk = [bool]$dnsIp }
}

function Test-ReaneVaultCreds {
    try {
        $list = (& cmdkey.exe /list 2>&1 | Out-String)
        $h1 = [regex]::Escape($Script:Cfg.PrimaryHost)
        $h2 = [regex]::Escape($Script:Cfg.FallbackIP)
        $u  = [regex]::Escape($Script:Cfg.Username)
        if (($list -match $h1 -or $list -match $h2) -and ($list -match $u)) { return $true }
        return $false
    } catch { return $false }
}

function Save-ReaneVaultCreds {
    param([string]$TargetHost, [string]$PlainPassword)
    if (-not $PlainPassword) { return }
    $hosts = @($TargetHost)
    if ($TargetHost -ne $Script:Cfg.PrimaryHost) { $hosts += $Script:Cfg.PrimaryHost }
    if ($TargetHost -ne $Script:Cfg.FallbackIP)  { $hosts += $Script:Cfg.FallbackIP }
    foreach ($h in ($hosts | Select-Object -Unique)) {
        & cmdkey.exe "/delete:$h" 2>&1 | Out-Null
        & cmdkey.exe "/add:$h" "/user:$($Script:Cfg.Username)" "/pass:$PlainPassword" 2>&1 | Out-Null
    }
}

function Clear-ReaneVaultCreds {
    foreach ($h in (@($Script:Cfg.PrimaryHost, $Script:Cfg.FallbackIP) | Select-Object -Unique)) {
        & cmdkey.exe "/delete:$h" 2>&1 | Out-Null
    }
}

function Get-ReaneDriveCatalog {
    $letters = [char[]]([int][char]'Z'..[int][char]'D')
    $logical = @{}
    try {
        Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
            $k = $_.DeviceID.TrimEnd(':').ToUpper()
            $logical[$k] = $_
        }
    } catch {
        [System.IO.DriveInfo]::GetDrives() | ForEach-Object {
            $k = $_.Name.Substring(0,1).ToUpper()
            $logical[$k] = $_
        }
    }
    $regNet = @{}
    if (Test-Path "HKCU:\Network") {
        Get-ChildItem "HKCU:\Network" -ErrorAction SilentlyContinue | ForEach-Object {
            $k = $_.PSChildName.ToUpper()
            try {
                $rpObj = Get-ItemProperty -Path $_.PSPath -Name RemotePath -ErrorAction SilentlyContinue
                if ($rpObj -and $rpObj.RemotePath) { $regNet[$k] = [string]$rpObj.RemotePath }
            } catch {}
        }
    }

    $items = New-Object System.Collections.ArrayList
    $shareEsc = [regex]::Escape($Script:Cfg.ShareName)
    $host1Esc = [regex]::Escape($Script:Cfg.PrimaryHost)
    $host2Esc = [regex]::Escape($Script:Cfg.FallbackIP)

    foreach ($ch in $letters) {
        $L = [string]$ch
        $status = "FREE"
        $detail = "Свободна"
        $remotePath = ""
        $isOurShare = $false

        if ($regNet.ContainsKey($L)) {
            $remotePath = $regNet[$L]
            if ($remotePath -match "($host1Esc|$host2Esc)\\$shareEsc(\\|$)") {
                $isOurShare = $true
                $status = "REANE_OURS"
                $detail = if ($logical.ContainsKey($L) -and (Test-Path "${L}:\" -ErrorAction SilentlyContinue)) { "Наш диск (Подключён)" } else { "Наш диск (Отключён / Красный крест)" }
            } else {
                $status = "OTHER_NET"
                $detail = "Сетевой: $remotePath"
            }
        } elseif ($logical.ContainsKey($L)) {
            $d = $logical[$L]
            $pName = ""
            try { if ($d.PSObject.Properties["ProviderName"]) { $pName = [string]$d.ProviderName } } catch {}
            if ($pName -and ($pName -match "($host1Esc|$host2Esc)\\$shareEsc(\\|$)")) {
                $isOurShare = $true
                $remotePath = $pName
                $status = "REANE_OURS"
                $detail = "Наш диск (Активен)"
            } elseif ($pName) {
                $status = "OTHER_NET"
                $remotePath = $pName
                $detail = "Сетевой: $pName"
            } else {
                $status = "LOCAL"
                $vol = ""
                try { if ($d.PSObject.Properties["VolumeName"]) { $vol = [string]$d.VolumeName } } catch {}
                $detail = if ($vol) { "Локальный ($vol)" } else { "Локальный диск" }
            }
        }

        [void]$items.Add([pscustomobject]@{
            Letter     = $L
            Display    = "${L}:  —  $detail"
            Status     = $status
            Detail     = $detail
            RemotePath = $remotePath
            IsOurShare = $isOurShare
        })
    }
    return $items
}

function Get-ReaneBestDriveLetter {
    $cat = Get-ReaneDriveCatalog
    $ours = $cat | Where-Object { $_.IsOurShare } | Select-Object -First 1
    if ($ours) { return $ours.Letter }
    $pref = $cat | Where-Object { $_.Letter -eq $Script:Cfg.PreferredDrive -and $_.Status -eq "FREE" } | Select-Object -First 1
    if ($pref) { return $pref.Letter }
    $free = $cat | Where-Object { $_.Status -eq "FREE" } | Select-Object -First 1
    if ($free) { return $free.Letter }
    return $Script:Cfg.PreferredDrive
}

function Clear-ReaneStaleSessions {
    param([string]$Letter = "")
    $h1 = $Script:Cfg.PrimaryHost
    $h2 = $Script:Cfg.FallbackIP
    $sh = $Script:Cfg.ShareName
    if ($Letter) {
        & net.exe use "${Letter}:" /delete /y 2>&1 | Out-Null
    }
    foreach ($t in @("\\$h1\$sh", "\\$h2\$sh", "\\$h1\IPC$", "\\$h2\IPC$")) {
        & net.exe use $t /delete /y 2>&1 | Out-Null
    }
}

function Set-ReaneExplorerLabel {
    param([string]$Letter, [string]$TargetHost)
    $label = "$($Script:Cfg.ShareName) — REANE MeshNet"
    $mpKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##$TargetHost#$($Script:Cfg.ShareName)"
    try {
        if (-not (Test-Path $mpKey)) { New-Item -Path $mpKey -Force | Out-Null }
        Set-ItemProperty -Path $mpKey -Name "_LabelFromReg" -Value $label -Type String -Force -ErrorAction SilentlyContinue
    } catch {}
    try {
        $shell = New-Object -ComObject Shell.Application
        $ns = $shell.NameSpace("${Letter}:\")
        if ($ns) { $ns.Self.Name = $label }
    } catch {}
}

function Get-ReaneDriveQuota {
    param([string]$Letter)
    try {
        $d = Get-PSDrive -Name $Letter -ErrorAction Stop
        $freeGb = [math]::Round($d.Free / 1GB, 2)
        $usedGb = [math]::Round($d.Used / 1GB, 2)
        $totGb  = [math]::Round(($d.Free + $d.Used) / 1GB, 2)
        $pct    = if ($totGb -gt 0) { [math]::Round(($usedGb / $totGb) * 100, 0) } else { 0 }
        return [ordered]@{ Ok = $true; FreeGB = $freeGb; UsedGB = $usedGb; TotalGB = $totGb; Percent = $pct }
    } catch {
        return [ordered]@{ Ok = $false; FreeGB = 0; UsedGB = 0; TotalGB = 0; Percent = 0 }
    }
}

function Invoke-ReaneConnect {
    param(
        [string]$Letter,
        [string]$PlainPassword = "",
        [bool]$SaveToVault = $true,
        [bool]$OpenExplorer = $false
    )
    $L = $Letter.Trim().TrimEnd(':').ToUpper()
    if ($L -notmatch '^[D-Z]$') { return @{ Ok = $false; NeedPassword = $false; Message = "Некорректная буква диска: $Letter" } }

    $cat = Get-ReaneDriveCatalog
    $slot = $cat | Where-Object { $_.Letter -eq $L } | Select-Object -First 1
    if ($slot -and $slot.Status -eq "LOCAL") {
        return @{ Ok = $false; NeedPassword = $false; Message = "Буква ${L}: занята локальным диском ($($slot.Detail)). Выберите свободную букву." }
    }

    $target = Resolve-ReaneSmbTarget -AllowFlushDns
    if (-not $target.Reachable) {
        return @{
            Ok = $false
            NeedPassword = $false
            Message = "Порт SMB 445 на $($Script:Cfg.PrimaryHost) ($($Script:Cfg.FallbackIP)) недоступен. Проверьте NetBird VPN или запустите «Мастер решения проблем»."
        }
    }
    $th = $target.TargetHost
    $unc = "\\$th\$($Script:Cfg.ShareName)"

    Clear-ReaneStaleSessions -Letter $L

    $hasVault = Test-ReaneVaultCreds
    if ($PlainPassword) {
        if ($SaveToVault) {
            Save-ReaneVaultCreds -TargetHost $th -PlainPassword $PlainPassword
            $out = (& net.exe use "${L}:" $unc /persistent:yes 2>&1 | Out-String).Trim()
        } else {
            $out = (& net.exe use "${L}:" $unc "/user:$($Script:Cfg.Username)" $PlainPassword /persistent:no 2>&1 | Out-String).Trim()
        }
    } elseif ($hasVault) {
        $out = (& net.exe use "${L}:" $unc /persistent:yes 2>&1 | Out-String).Trim()
    } else {
        return @{ Ok = $false; NeedPassword = $true; Message = "Введите пароль от сетевой папки $($Script:Cfg.ShareName) (логин $($Script:Cfg.Username))." }
    }

    if ($LASTEXITCODE -ne 0) {
        if ($PlainPassword -and $SaveToVault) {
            $out2 = (& net.exe use "${L}:" $unc "/user:$($Script:Cfg.Username)" $PlainPassword /persistent:yes 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) { $out = $out2 }
        }
    }

    if ($LASTEXITCODE -ne 0) {
        $hint = ""
        if ($out -match "1219") { $hint = " (Конфликт сессий 1219 — запустите «Мастер решения проблем»)" }
        elseif ($out -match "86|1326") { $hint = " (Неверный пароль или логин — перепроверьте учётные данные в MeshNet)" }
        elseif ($out -match "67|53") { $hint = " (Ошибка сети 67/53 — проверьте NetBird и порт 445)" }
        elseif ($out -match "85") { $hint = " (Буква ${L}: занята — выберите другую букву)" }
        return @{ Ok = $false; NeedPassword = $false; Message = "Не удалось подключить ${L}: -> ${unc}. ${out}${hint}" }
    }

    Set-ReaneExplorerLabel -Letter $L -TargetHost $th
    $quota = Get-ReaneDriveQuota -Letter $L
    if ($OpenExplorer) {
        try { Start-Process explorer.exe "${L}:\" } catch {}
    }
    $fbNote = if ($target.UsedFallback) { " (через прямой IP $th)" } else { "" }
    return @{
        Ok           = $true
        NeedPassword = $false
        Letter       = $L
        Unc          = $unc
        TargetHost   = $th
        Quota        = $quota
        Message      = "Диск ${L}: успешно подключён к ${unc}${fbNote}!"
    }
}

function Invoke-ReaneReconnect {
    param([string]$Letter, [string]$PlainPassword = "", [bool]$WaitForWt0 = $false)
    if ($WaitForWt0) {
        for ($i = 0; $i -lt 22; $i++) {
            $nb = Get-ReaneNetBirdStatus
            if ($nb.Wt0Up -and (Test-ReaneTcpPort -TargetHost $Script:Cfg.FallbackIP -Port 445 -TimeoutMs 1500)) { break }
            Start-Sleep -Seconds 2
        }
    }
    try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}
    $L = if ($Letter) { $Letter.Trim().TrimEnd(':').ToUpper() } else { Get-ReaneBestDriveLetter }
    Clear-ReaneStaleSessions -Letter $L
    return Invoke-ReaneConnect -Letter $L -PlainPassword $PlainPassword -SaveToVault $true -OpenExplorer $false
}

function Invoke-ReaneRemove {
    param([string]$Letter, [bool]$PurgeVault = $true)
    $L = $Letter.Trim().TrimEnd(':').ToUpper()
    $removed = New-Object System.Collections.ArrayList

    $cat = Get-ReaneDriveCatalog
    $targets = @($L)
    foreach ($it in $cat) {
        if ($it.IsOurShare -and ($targets -notcontains $it.Letter)) { $targets += $it.Letter }
    }

    foreach ($drv in $targets) {
        if ($drv -notmatch '^[D-Z]$') { continue }
        $slot = $cat | Where-Object { $_.Letter -eq $drv } | Select-Object -First 1
        if ($slot -and $slot.Status -eq "LOCAL") { continue }
        & net.exe use "${drv}:" /delete /y 2>&1 | Out-Null
        $regKey = "HKCU:\Network\$drv"
        if (Test-Path $regKey) {
            try { Remove-Item -Path $regKey -Recurse -Force -ErrorAction SilentlyContinue } catch {}
        }
        [void]$removed.Add("${drv}:")
    }

    Clear-ReaneStaleSessions

    foreach ($h in (@($Script:Cfg.PrimaryHost, $Script:Cfg.FallbackIP) | Select-Object -Unique)) {
        $mp = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##$h#$($Script:Cfg.ShareName)"
        if (Test-Path $mp) {
            try { Remove-Item -Path $mp -Recurse -Force -ErrorAction SilentlyContinue } catch {}
        }
    }

    if ($PurgeVault) { Clear-ReaneVaultCreds }

    try {
        $t = Get-ScheduledTask -TaskName $Script:TaskName -ErrorAction SilentlyContinue
        if ($t) { Unregister-ScheduledTask -TaskName $Script:TaskName -Confirm:$false -ErrorAction SilentlyContinue }
    } catch {}

    $listStr = if ($removed.Count -gt 0) { ($removed -join ", ") } else { "${L}:" }
    $vaultTxt = if ($PurgeVault) { ", учётные данные удалены из Windows Vault" } else { "" }
    return @{
        Ok      = $true
        Message = "Диск $listStr полностью удалён из Windows (очищены реестр, сессии IPC$ и кэш Проводника${vaultTxt})."
    }
}

function Invoke-ReaneTroubleshoot {
    $steps = New-Object System.Collections.ArrayList
    $addStep = {
        param([string]$Num, [string]$Title, [string]$State, [string]$Detail)
        [void]$steps.Add([pscustomobject]@{ Num = $Num; Title = $Title; State = $State; Detail = $Detail })
    }

    # Step 1: REANE Trust Digital Signature
    $tr = Get-ReaneTrustInfo
    if ($tr.IsValid) {
        & $addStep "1/8" "Цифровая подпись REANE Trust" "OK" "Valid · $($tr.Signer) | TSA: $($tr.Timestamp)"
    } elseif ($tr.IsReaneSigner -and $tr.Status -ne "HashMismatch") {
        & $addStep "1/8" "Цифровая подпись REANE Trust" "WARN" "Подпись REANE цела, но REANE Root CA не установлен в LocalMachine\Root. Выполните «Подготовка Windows»."
    } else {
        & $addStep "1/8" "Цифровая подпись REANE Trust" "FAIL" "Статус: $($tr.Status). Скачайте свежий пакет на $($Script:Cfg.PortalUrl)."
    }

    # Step 2: NetBird VPN & wt0 interface
    $nb = Get-ReaneNetBirdStatus
    if ($nb.Wt0Up -and $nb.ServiceState -eq "Running") {
        & $addStep "2/8" "NetBird VPN и интерфейс wt0" "OK" "Служба Running · IP wt0: $($nb.Wt0Ip) · $($nb.PeerSummary)"
    } elseif ($nb.Installed -and $nb.ServiceState -ne "Running") {
        $fixed = $false
        if (Test-ReaneIsAdmin) {
            try { Start-Service -Name "NetBird*" -ErrorAction Stop; Start-Sleep -Seconds 3; $fixed = $true } catch {}
        }
        if ($fixed) {
            $nb = Get-ReaneNetBirdStatus
            & $addStep "2/8" "NetBird VPN и интерфейс wt0" "FIXED" "Служба NetBird была остановлена и запущена автоматически (wt0: $($nb.Wt0Ip))."
        } else {
            & $addStep "2/8" "NetBird VPN и интерфейс wt0" "FAIL" "Служба NetBird не запущена ($($nb.ServiceState)). Запустите клиент NetBird в трее и подключитесь."
        }
    } else {
        & $addStep "2/8" "NetBird VPN и интерфейс wt0" "FAIL" "Интерфейс wt0 (100.76.*) не найден. Установите или подключите NetBird VPN."
    }

    # Step 3: DNS resolution + Auto-Flush
    $dnsIp = ""
    try {
        $r = Resolve-DnsName -Name $Script:Cfg.PrimaryHost -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
        if ($r) { $dnsIp = $r.IPAddress }
    } catch {}
    if ($dnsIp -eq $Script:Cfg.FallbackIP) {
        & $addStep "3/8" "DNS-разрешение $($Script:Cfg.PrimaryHost)" "OK" "$($Script:Cfg.PrimaryHost) -> $dnsIp"
    } else {
        try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}
        try { & ipconfig.exe /flushdns | Out-Null } catch {}
        try {
            $r2 = Resolve-DnsName -Name $Script:Cfg.PrimaryHost -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
            if ($r2) { $dnsIp = $r2.IPAddress }
        } catch {}
        if ($dnsIp) {
            & $addStep "3/8" "DNS-разрешение $($Script:Cfg.PrimaryHost)" "FIXED" "Кэш DNS сброшен: $($Script:Cfg.PrimaryHost) -> $dnsIp"
        } else {
            & $addStep "3/8" "DNS-разрешение $($Script:Cfg.PrimaryHost)" "WARN" "Имя не резолвится — мастер автоматически использует резервный IP $($Script:Cfg.FallbackIP)."
        }
    }

    # Step 4: Fast TCP 445 + ICMP Check
    $p445Host = if ($dnsIp) { Test-ReaneTcpPort -TargetHost $Script:Cfg.PrimaryHost -Port 445 -TimeoutMs 2500 } else { $false }
    $p445Ip   = Test-ReaneTcpPort -TargetHost $Script:Cfg.FallbackIP -Port 445 -TimeoutMs 2500
    $pingOk   = Test-Connection -ComputerName $Script:Cfg.FallbackIP -Count 1 -Quiet -ErrorAction SilentlyContinue
    if ($p445Host) {
        & $addStep "4/8" "TCP-порт 445 (SMB3)" "OK" "$($Script:Cfg.PrimaryHost):445 и $($Script:Cfg.FallbackIP):445 открыты и отвечают."
    } elseif ($p445Ip) {
        & $addStep "4/8" "TCP-порт 445 (SMB3)" "WARN" "Доступен прямой IP $($Script:Cfg.FallbackIP):445, но имя $($Script:Cfg.PrimaryHost) не резолвится."
    } elseif ($pingOk) {
        & $addStep "4/8" "TCP-порт 445 (SMB3)" "FAIL" "Ping до $($Script:Cfg.FallbackIP) проходит, но TCP 445 закрыт! Проверьте Windows Firewall или статус Samba на сервере."
    } else {
        & $addStep "4/8" "TCP-порт 445 (SMB3)" "FAIL" "Нет связи с $($Script:Cfg.FallbackIP) (ни ICMP, ни TCP 445). Проверьте подключение NetBird VPN."
    }

    # Step 5: Windows SMB Client Services & SMB2/3 Signing
    $lw = Get-Service -Name "LanmanWorkstation" -ErrorAction SilentlyContinue
    $lwState = if ($lw) { [string]$lw.Status } else { "Не найдена" }
    $smbDetail = "LanmanWorkstation: $lwState"
    try {
        $sc = Get-SmbClientConfiguration -ErrorAction Stop
        $smbDetail += " · RequireSigning=$($sc.RequireSecuritySignature)"
    } catch {}
    if ($lw -and $lw.Status -eq "Running") {
        & $addStep "5/8" "Служба Windows SMB3 (LanmanWorkstation)" "OK" $smbDetail
    } else {
        & $addStep "5/8" "Служба Windows SMB3 (LanmanWorkstation)" "FAIL" "Служба LanmanWorkstation не запущена! Запустите «Подготовка Windows»."
    }

    # Step 6: Windows Defender Firewall Outbound 445 Check
    $fwBlock = $false
    try {
        $rules = Get-NetFirewallRule -Direction Outbound -Enabled True -Action Block -ErrorAction SilentlyContinue
        foreach ($rule in $rules) {
            $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
            if ($pf -and ($pf.RemotePort -contains "445" -or $pf.RemotePort -eq "445")) {
                $fwBlock = $true
                & $addStep "6/8" "Windows Defender Firewall (порт 445)" "WARN" "Найдено блокирующее исходящее правило: $($rule.DisplayName). Запустите «Подготовка Windows»."
                break
            }
        }
    } catch {}
    if (-not $fwBlock) {
        & $addStep "6/8" "Windows Defender Firewall (порт 445)" "OK" "Блокирующих исходящих правил для TCP 445 не обнаружено."
    }

    # Step 7: Stale Session / Error 1219 / Red X Check & Auto-Clean
    $nuOut = (& net.exe use 2>&1 | Out-String)
    $h1e = [regex]::Escape($Script:Cfg.PrimaryHost)
    $h2e = [regex]::Escape($Script:Cfg.FallbackIP)
    $hasBroken = ($nuOut -match "(Unavailable|Недоступно|Disconnected|Отключено).*($h1e|$h2e)")
    if ($hasBroken) {
        Clear-ReaneStaleSessions
        & $addStep "7/8" "Конфликты сессий (Error 1219 / Красный крест)" "FIXED" "Обнаружены и очищены зависшие/разорванные SMB-сессии к $($Script:Cfg.PrimaryHost)."
    } else {
        & $addStep "7/8" "Конфликты сессий (Error 1219 / Красный крест)" "OK" "Зависших конфликтующих сессий нет."
    }

    # Step 8: EnableLinkedConnections + Vault Creds
    $elc = 0
    try {
        $v = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLinkedConnections" -ErrorAction SilentlyContinue
        if ($v -and $v.PSObject.Properties["EnableLinkedConnections"]) { $elc = [int]$v.EnableLinkedConnections }
    } catch {}
    $vaultOk = Test-ReaneVaultCreds
    if ($elc -eq 1 -and $vaultOk) {
        & $addStep "8/8" "UAC-видимость и Windows Vault" "OK" "EnableLinkedConnections=1 · Учётные данные $($Script:Cfg.Username) сохранены в Vault."
    } else {
        $notes = @()
        if ($elc -ne 1) { $notes += "EnableLinkedConnections не включён (диски из Admin не видны в Проводнике)" }
        if (-not $vaultOk) { $notes += "Пароль ещё не сохранён в Windows Vault" }
        & $addStep "8/8" "UAC-видимость и Windows Vault" "WARN" ($notes -join "; ")
    }

    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("=== REANE MeshDrive Diagnostic Report (Zero-Secret) ===")
    [void]$sb.AppendLine("Timestamp:    $ts")
    [void]$sb.AppendLine("Version:      REANE MeshDrive Manager v$($Script:Cfg.Version)")
    [void]$sb.AppendLine("OS:           $([System.Environment]::OSVersion.VersionString) | PS $($PSVersionTable.PSVersion)")
    [void]$sb.AppendLine("Share:        \\$($Script:Cfg.PrimaryHost)\$($Script:Cfg.ShareName) (User: $($Script:Cfg.Username))")
    [void]$sb.AppendLine("Script SHA256:$($tr.Sha256)")
    [void]$sb.AppendLine("Trust Sign:   $($tr.Status) | $($tr.Signer)")
    [void]$sb.AppendLine("--- Steps ---")
    foreach ($s in $steps) {
        [void]$sb.AppendLine("[$($s.Num)] [$($s.State)] $($s.Title): $($s.Detail)")
    }
    [void]$sb.AppendLine("Support:      $($Script:Cfg.SupportUrl)")

    return @{ Steps = $steps; Report = $sb.ToString() }
}

function Invoke-ReanePrepareWindows {
    param(
        [string]$Letter = $Script:Cfg.PreferredDrive,
        [bool]$InstallRootCa = $true,
        [bool]$EnableLinkedConn = $true,
        [bool]$ConfigureSmb = $true,
        [bool]$ConfigureFirewall = $true,
        [bool]$InstallAutoTask = $true
    )
    $log = New-Object System.Collections.ArrayList
    if (-not (Test-ReaneIsAdmin)) {
        return @{ Ok = $false; NeedElevation = $true; Log = @("Требуются права Администратора (UAC) для системной настройки Windows.") }
    }

    if ($InstallRootCa) {
        try {
            $existing = Get-ChildItem "Cert:\LocalMachine\Root" -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "*$($Script:Cfg.RootCaSubject)*" }
            if ($existing) {
                $firstCa = $existing | Select-Object -First 1
                [void]$log.Add("[OK] REANE Ecosystem Trust Root CA уже установлен (Thumbprint: $($firstCa.Thumbprint)).")
            } else {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
                $tmpCrt = Join-Path $env:TEMP ("reane-root-ca-" + [guid]::NewGuid().ToString("N").Substring(0,8) + ".crt")
                try {
                    Invoke-WebRequest -Uri $Script:Cfg.RootCaUrl -OutFile $tmpCrt -UseBasicParsing -TimeoutSec 15
                    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($tmpCrt)
                    if ($cert.Subject -notlike "*$($Script:Cfg.RootCaSubject)*") {
                        throw "Неожиданный Subject сертификата: $($cert.Subject)"
                    }
                    foreach ($loc in @([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine, [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)) {
                        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, $loc)
                        $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                        $st.Add($cert)
                        $st.Close()
                    }
                    [void]$log.Add("[OK] Установлен REANE Ecosystem Trust Root CA (SHA-1: $($cert.Thumbprint)).")
                } finally {
                    if (Test-Path $tmpCrt) { Remove-Item -Force $tmpCrt -ErrorAction SilentlyContinue }
                }
            }
            # Also trust REANE Official Release Signer in TrustedPublisher so AllSigned runs with zero prompts
            if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
                $mySig = Get-AuthenticodeSignature -FilePath $PSCommandPath -ErrorAction SilentlyContinue
                if ($mySig -and $mySig.SignerCertificate -and $mySig.SignerCertificate.Subject -like "*REANE Official Release Signer*" -and $mySig.Status -ne "HashMismatch") {
                    foreach ($loc in @([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine, [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)) {
                        $tpSt = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::TrustedPublisher, $loc)
                        $tpSt.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                        $tpSt.Add($mySig.SignerCertificate)
                        $tpSt.Close()
                    }
                    [void]$log.Add("[OK] Издатель REANE Official Release Signer добавлен в TrustedPublisher (запуск AllSigned без предупреждений).")
                }
            }
        } catch {
            [void]$log.Add("[WARN] Установка REANE Root CA: $($_.Exception.Message)")
        }
    }

    if ($EnableLinkedConn) {
        try {
            $sysPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
            Set-ItemProperty -Path $sysPath -Name "EnableLinkedConnections" -Value 1 -Type DWord -Force
            [void]$log.Add("[OK] Включён EnableLinkedConnections=1 (общая видимость сетевых дисков в Проводнике и UAC).")
        } catch {
            [void]$log.Add("[WARN] EnableLinkedConnections: $($_.Exception.Message)")
        }
    }

    if ($ConfigureSmb) {
        try {
            Set-Service -Name "LanmanWorkstation" -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name "LanmanWorkstation" -ErrorAction SilentlyContinue
            Set-SmbClientConfiguration -EnableBandwidthThrottling $false -Confirm:$false -ErrorAction SilentlyContinue
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" -Name "KeepConn" -Value 65535 -Type DWord -Force -ErrorAction SilentlyContinue
            [void]$log.Add("[OK] Служба LanmanWorkstation (SMB3) переведена в Авто, KeepConn оптимизирован.")
        } catch {
            [void]$log.Add("[WARN] Настройка SMB3: $($_.Exception.Message)")
        }
    }

    if ($ConfigureFirewall) {
        try {
            $ruleName = "REANE MeshNet SMB3 Outbound (100.76.0.0/16)"
            $oldRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
            if ($oldRule) { Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue }
            New-NetFirewallRule -DisplayName $ruleName `
                -Direction Outbound -Action Allow -Protocol TCP -RemotePort 445 `
                -RemoteAddress "100.76.0.0/16" -Profile Any `
                -Description "Zero-Trust SMB3 access strictly to REANE MeshNet overlay (100.76.0.0/16)" | Out-Null
            [void]$log.Add("[OK] Создано Zero-Trust правило Firewall: TCP 445 разрешён строго в подсеть 100.76.0.0/16.")
        } catch {
            [void]$log.Add("[WARN] Правило Firewall: $($_.Exception.Message)")
        }
    }

    if ($InstallAutoTask -and $PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        try {
            $L = $Letter.Trim().TrimEnd(':').ToUpper()
            $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action Reconnect -DriveLetter $L -Quiet"
            $trig = New-ScheduledTaskTrigger -AtLogOn
            $trig.Delay = "PT15S"
            $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
            Register-ScheduledTask -TaskName $Script:TaskName -Action $act -Trigger $trig -Settings $set -Force -Description "REANE MeshDrive automatic reconnect for $($Script:Cfg.ShareName) (${L}:) after NetBird wt0 startup" | Out-Null
            [void]$log.Add("[OK] Настроено авто-переподключение диска ${L}: при входе в Windows (задача $($Script:TaskName)).")
        } catch {
            [void]$log.Add("[WARN] Планировщик авто-переподключения: $($_.Exception.Message)")
        }
    }

    return @{ Ok = $true; Log = $log }
}

# ==============================================================================
# 2. ANSI / UNICODE INTERACTIVE CLI MODE (-CLI)
# ==============================================================================

function Start-ReaneCliMode {
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        [Console]::InputEncoding  = [System.Text.Encoding]::UTF8
    } catch {}

    function Read-MaskedPassword {
        $sec = Read-Host "  Введите пароль для $($Script:Cfg.Username) (ввод скрыт)" -AsSecureString
        if (-not $sec) { return "" }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try { return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }

    function Show-Header {
        Clear-Host
        $nb = Get-ReaneNetBirdStatus
        $p445 = Test-ReaneTcpPort -TargetHost $Script:Cfg.FallbackIP -Port 445 -TimeoutMs 1500
        $tr = Get-ReaneTrustInfo
        Write-Host ""
        Write-Host "  ╔════════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
        Write-Host "  ║   REANE MESHDRIVE MANAGER v$($Script:Cfg.Version)  ·  ZTNA SMB3 ENTERPRISE        ║" -ForegroundColor White
        Write-Host "  ╚════════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
        Write-Host ("  Папка:   \\{0}\{1}   |   Логин: {2}" -f $Script:Cfg.PrimaryHost, $Script:Cfg.ShareName, $Script:Cfg.Username) -ForegroundColor Gray
        $nbTxt  = if ($nb.Wt0Up) { "ONLINE ($($nb.Wt0Ip))" } else { "OFFLINE" }
        $pTxt   = if ($p445) { "OPEN" } else { "CLOSED" }
        $trTxt  = if ($tr.IsValid) { "VALID (REANE Trust)" } else { $tr.Status }
        Write-Host -NoNewline "  Статус:  NetBird: " -ForegroundColor DarkGray
        Write-Host -NoNewline $nbTxt -ForegroundColor $(if ($nb.Wt0Up) { "Green" } else { "Red" })
        Write-Host -NoNewline "  |  SMB3 :445: " -ForegroundColor DarkGray
        Write-Host -NoNewline $pTxt -ForegroundColor $(if ($p445) { "Green" } else { "Red" })
        Write-Host -NoNewline "  |  Подпись: " -ForegroundColor DarkGray
        Write-Host $trTxt -ForegroundColor $(if ($tr.IsValid) { "Green" } else { "Yellow" })
        Write-Host "  ──────────────────────────────────────────────────────────────────────" -ForegroundColor DarkCyan
    }

    while ($true) {
        Show-Header
        $bestL = Get-ReaneBestDriveLetter
        Write-Host "  [1] Подключить диск (выбор буквы D:..Z:, сейчас рекомендована ${bestL}:)" -ForegroundColor White
        Write-Host "  [2] Переподключить / Починить диск («красный крест»)" -ForegroundColor Green
        Write-Host "  [3] Полностью удалить диск из Windows (очистка реестра и Vault)" -ForegroundColor Red
        Write-Host "  [4] Мастер решения проблем (8-шаговая диагностика + отчёт Support)" -ForegroundColor Cyan
        Write-Host "  [5] Подготовка Windows (REANE Root CA, UAC, Firewall 100.76/16, Автостарт)" -ForegroundColor Yellow
        Write-Host "  [6] Паспорт цифровой подписи REANE Trust" -ForegroundColor Magenta
        Write-Host "  [7] Проверить обновления через REANE Trust ($($Script:Cfg.ArtifactId))" -ForegroundColor Cyan
        Write-Host "  [0] Выход" -ForegroundColor DarkGray
        Write-Host ""
        $choice = (Read-Host "  Выберите пункт [0-7]").Trim()

        switch ($choice) {
            "1" {
                $cat = Get-ReaneDriveCatalog
                Write-Host ""
                Write-Host "  Доступные буквы дисков:" -ForegroundColor Cyan
                foreach ($it in $cat) {
                    $col = switch ($it.Status) { "FREE" { "Green" } "REANE_OURS" { "Cyan" } "OTHER_NET" { "Yellow" } default { "DarkGray" } }
                    Write-Host ("    {0}:  {1}" -f $it.Letter, $it.Detail) -ForegroundColor $col
                }
                $inL = (Read-Host "  Буква диска [Enter = ${bestL}]").Trim().TrimEnd(':').ToUpper()
                if (-not $inL) { $inL = $bestL }
                $pwd = ""
                if (-not (Test-ReaneVaultCreds)) {
                    $pwd = Read-MaskedPassword
                } else {
                    Write-Host "  [OK] Найдены сохранённые учётные данные в Windows Vault." -ForegroundColor Green
                }
                $r = Invoke-ReaneConnect -Letter $inL -PlainPassword $pwd -SaveToVault $true -OpenExplorer $true
                Write-Host ("  " + $r.Message) -ForegroundColor $(if ($r.Ok) { "Green" } else { "Red" })
                if ($r.Ok -and $r.ContainsKey("Quota") -and $r.Quota.Ok) {
                    Write-Host ("  Квота: занято {0} ГБ из {1} ГБ ({2}%), свободно {3} ГБ" -f $r.Quota.UsedGB, $r.Quota.TotalGB, $r.Quota.Percent, $r.Quota.FreeGB) -ForegroundColor Cyan
                }
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "2" {
                $inL = (Read-Host "  Буква диска для переподключения [Enter = ${bestL}]").Trim().TrimEnd(':').ToUpper()
                if (-not $inL) { $inL = $bestL }
                $r = Invoke-ReaneReconnect -Letter $inL
                if (-not $r.Ok -and $r.ContainsKey("NeedPassword") -and $r.NeedPassword) {
                    $pwd = Read-MaskedPassword
                    $r = Invoke-ReaneReconnect -Letter $inL -PlainPassword $pwd
                }
                Write-Host ("  " + $r.Message) -ForegroundColor $(if ($r.Ok) { "Green" } else { "Red" })
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "3" {
                $inL = (Read-Host "  Буква диска для удаления [Enter = ${bestL}]").Trim().TrimEnd(':').ToUpper()
                if (-not $inL) { $inL = $bestL }
                $confirm = (Read-Host "  Удалить диск ${inL}: и очистить сохранённый пароль из Windows Vault? (y/N)").Trim().ToLower()
                if ($confirm -eq "y" -or $confirm -eq "yes" -or $confirm -eq "д") {
                    $r = Invoke-ReaneRemove -Letter $inL -PurgeVault $true
                    Write-Host ("  " + $r.Message) -ForegroundColor Green
                }
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "4" {
                Write-Host "`n  Запуск 8-шаговой диагностики..." -ForegroundColor Cyan
                $diag = Invoke-ReaneTroubleshoot
                foreach ($s in $diag.Steps) {
                    $c = switch ($s.State) { "OK" { "Green" } "FIXED" { "Cyan" } "WARN" { "Yellow" } default { "Red" } }
                    Write-Host ("  [{0}] [{1,-5}] {2} — {3}" -f $s.Num, $s.State, $s.Title, $s.Detail) -ForegroundColor $c
                }
                try { Set-Clipboard -Value $diag.Report -ErrorAction SilentlyContinue; Write-Host "`n  [OK] Диагностический отчёт скопирован в буфер обмена." -ForegroundColor Green } catch {}
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "5" {
                if (-not (Test-ReaneIsAdmin)) {
                    Write-Host "  Запрашиваю права Администратора (UAC) для подготовки Windows..." -ForegroundColor Yellow
                    Start-Process powershell.exe -ArgumentList ("-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -CLI -ElevatedPrep -DriveLetter $bestL") -Verb RunAs -Wait
                } else {
                    $p = Invoke-ReanePrepareWindows -Letter $bestL
                    foreach ($line in $p.Log) { Write-Host ("  " + $line) -ForegroundColor Cyan }
                }
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "6" {
                $tr = Get-ReaneTrustInfo
                Write-Host ""
                Write-Host "  Статус подписи: $($tr.Status)" -ForegroundColor $(if ($tr.IsValid) { "Green" } else { "Yellow" })
                Write-Host "  Издатель:       $($tr.Signer)" -ForegroundColor White
                Write-Host "  Центр CA:       $($tr.Issuer)" -ForegroundColor Gray
                Write-Host "  Штамп TSA:      $($tr.Timestamp)" -ForegroundColor Cyan
                Write-Host "  Отпечаток:      $($tr.Thumbprint)" -ForegroundColor DarkGray
                Write-Host "  SHA-256 файла:  $($tr.Sha256)" -ForegroundColor DarkCyan
                Write-Host "  Портал Trust:   $($Script:Cfg.TrustUrl)" -ForegroundColor Blue
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "7" {
                Write-Host "`n  Проверка актуальной версии в REANE Trust..." -ForegroundColor Cyan
                $u = Test-ReaneMeshDriveUpdate
                $col = if (-not $u.Ok) { "Red" } elseif ($u.Status -eq "REVOKED") { "Red" } elseif ($u.UpdateAvailable) { "Yellow" } else { "Green" }
                Write-Host ("  " + $u.Message) -ForegroundColor $col
                if ($u.Description) { Write-Host ("  Описание: " + $u.Description) -ForegroundColor Gray }
                if ($u.RemoteSha256) { Write-Host ("  Официальный SHA-256: " + $u.RemoteSha256) -ForegroundColor DarkCyan }
                Write-Host ("  Каталог релизов:     " + $u.DownloadUrl) -ForegroundColor Blue
                Read-Host "`n  Нажмите Enter..." | Out-Null
            }
            "0" { return }
        }
    }
}

# ==============================================================================
# 3. NATIVE WINDOWS WPF GUI MODE (REANE BRAND DESIGN)
# ==============================================================================

function Start-ReaneWpfGui {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase | Out-Null

    $toBrush = {
        param([string]$Hex)
        return (New-Object System.Windows.Media.BrushConverter).ConvertFromString($Hex)
    }

    [xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="REANE MeshDrive Manager v3.1"
        Width="820" Height="670" MinWidth="760" MinHeight="630"
        WindowStartupLocation="CenterScreen"
        Background="#F1F5F9"
        FontFamily="Segoe UI">
    <Window.Resources>
        <Style x:Key="PrimaryBtn" TargetType="Button">
            <Setter Property="Background" Value="#1868F8"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Padding" Value="14,9"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="9" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.90"/></Trigger>
                            <Trigger Property="IsPressed" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.80"/></Trigger>
                            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.45"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="SecondaryBtn" TargetType="Button" BasedOn="{StaticResource PrimaryBtn}">
            <Setter Property="Background" Value="#FFFFFF"/>
            <Setter Property="Foreground" Value="#0F172A"/>
            <Setter Property="BorderBrush" Value="#CBD5E1"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="9" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.88"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="ThemePillBtn" TargetType="Button">
            <Setter Property="Background" Value="#1E293B"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="BorderBrush" Value="#475569"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="10,5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="14" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#334155"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="ReaneTabItem" TargetType="TabItem">
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="12,7"/>
            <Setter Property="Foreground" Value="#475569"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="Transparent"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TabItem">
                        <Border x:Name="tbd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="9" Padding="{TemplateBinding Padding}" Margin="0,0,6,6">
                            <ContentPresenter x:Name="ContentSite" ContentSource="Header" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="tbd" Property="Background" Value="#1868F8"/>
                                <Setter TargetName="tbd" Property="BorderBrush" Value="#1868F8"/>
                                <Setter Property="Foreground" Value="White"/>
                            </Trigger>
                            <MultiTrigger>
                                <MultiTrigger.Conditions>
                                    <Condition Property="IsMouseOver" Value="True"/>
                                    <Condition Property="IsSelected" Value="False"/>
                                </MultiTrigger.Conditions>
                                <Setter TargetName="tbd" Property="Opacity" Value="0.82"/>
                            </MultiTrigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="CardBorder" TargetType="Border">
            <Setter Property="Background" Value="#FFFFFF"/>
            <Setter Property="BorderBrush" Value="#E2E8F0"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="12"/>
            <Setter Property="Padding" Value="16"/>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <Border x:Name="HeaderBar" Tag="KeepDark" Grid.Row="0" Padding="20,15">
            <Border.Background>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                    <GradientStop Color="#0B1224" Offset="0"/>
                    <GradientStop Color="#122652" Offset="0.65"/>
                    <GradientStop Color="#1847A8" Offset="1"/>
                </LinearGradientBrush>
            </Border.Background>
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <StackPanel Grid.Column="0">
                    <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                        <Border Background="#2563EB" CornerRadius="7" Padding="8,3" Margin="0,0,10,0">
                            <TextBlock Text="REANE MESHNET" Foreground="White" FontWeight="Bold" FontSize="11"/>
                        </Border>
                        <TextBlock Text="MeshDrive Manager v3.1" Foreground="White" FontSize="18.5" FontWeight="Bold" VerticalAlignment="Center"/>
                    </StackPanel>
                    <TextBlock x:Name="TxtHeaderSubtitle" Text="\\mail.mesh.server\share  ·  Zero-Trust SMB3" Foreground="#CBD5E1" FontSize="12" Margin="0,5,0,0"/>
                </StackPanel>
                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Border Background="#1E293B" CornerRadius="14" Padding="10,5" Margin="0,0,6,0" BorderBrush="#334155" BorderThickness="1">
                        <TextBlock x:Name="TxtBadgeNetBird" Text="● NetBird ..." Foreground="#94A3B8" FontSize="11.5" FontWeight="SemiBold"/>
                    </Border>
                    <Border Background="#1E293B" CornerRadius="14" Padding="10,5" Margin="0,0,6,0" BorderBrush="#334155" BorderThickness="1">
                        <TextBlock x:Name="TxtBadgeSmb" Text="● SMB3 :445 ..." Foreground="#94A3B8" FontSize="11.5" FontWeight="SemiBold"/>
                    </Border>
                    <Border Background="#1E293B" CornerRadius="14" Padding="10,5" Margin="0,0,6,0" BorderBrush="#334155" BorderThickness="1">
                        <TextBlock x:Name="TxtBadgeTrust" Text="Trust ..." Foreground="#94A3B8" FontSize="11.5" FontWeight="SemiBold"/>
                    </Border>
                    <Button x:Name="BtnToggleTheme" Content="🌙 Тёмная" Style="{StaticResource ThemePillBtn}" ToolTip="Переключить светлую / тёмную тему"/>
                </StackPanel>
            </Grid>
        </Border>

        <TabControl x:Name="MainTabs" Grid.Row="1" Margin="16,14,16,10" Background="Transparent" BorderThickness="0">

            <TabItem x:Name="TabDrive" Header="Диск и подключение" Style="{StaticResource ReaneTabItem}">
                <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,6,0,0">
                    <StackPanel>
                        <Border Tag="Card" Style="{StaticResource CardBorder}" Margin="0,0,0,12">
                            <Grid>
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="*"/>
                                    <ColumnDefinition Width="16"/>
                                    <ColumnDefinition Width="*"/>
                                </Grid.ColumnDefinitions>
                                <StackPanel Grid.Column="0">
                                    <TextBlock Tag="H1" Text="Выбор буквы диска (D: – Z:)" FontWeight="Bold" Foreground="#0F172A" FontSize="13"/>
                                    <TextBlock Tag="Muted" Text="Свободные и уже подключённые буквы определяются автоматически" Foreground="#64748B" FontSize="11" Margin="0,2,0,8"/>
                                    <ComboBox x:Name="CmbDrive" Height="34" FontSize="12.5" Padding="8,6" VerticalContentAlignment="Center"/>
                                    <StackPanel Orientation="Horizontal" Margin="0,8,0,0">
                                        <Button x:Name="BtnRefreshDrives" Tag="SecBtn" Content="Обновить список" Style="{StaticResource SecondaryBtn}" Padding="10,5" FontSize="11.5"/>
                                        <TextBlock x:Name="TxtDriveHint" Text="" Foreground="#0284C7" FontSize="11" VerticalAlignment="Center" Margin="10,0,0,0"/>
                                    </StackPanel>
                                </StackPanel>

                                <StackPanel Grid.Column="2">
                                    <TextBlock Tag="H1" Text="Учётные данные доступа (Zero-Plaintext)" FontWeight="Bold" Foreground="#0F172A" FontSize="13"/>
                                    <TextBlock x:Name="TxtLoginInfo" Tag="Muted" Text="Логин: psmb_..." Foreground="#475569" FontSize="11.5" Margin="0,2,0,6"/>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <PasswordBox x:Name="PwdBox" Grid.Column="0" Height="34" FontSize="13" Padding="8,6" VerticalContentAlignment="Center"/>
                                        <Button x:Name="BtnPastePwd" Tag="SecBtn" Grid.Column="1" Content="Вставить" Style="{StaticResource SecondaryBtn}" Padding="10,6" Margin="6,0,0,0" FontSize="11.5"/>
                                    </Grid>
                                    <CheckBox x:Name="ChkSaveVault" Tag="Check" Content="Сохранить в Диспетчере учётных данных Windows (DPAPI)" IsChecked="True" Margin="0,8,0,2" FontSize="11.5" Foreground="#334155"/>
                                    <TextBlock x:Name="TxtVaultState" Text="" FontSize="11" FontWeight="SemiBold" TextWrapping="Wrap"/>
                                </StackPanel>
                            </Grid>
                        </Border>

                        <Border Tag="Card" Style="{StaticResource CardBorder}" Margin="0,0,0,12">
                            <StackPanel>
                                <TextBlock Tag="H1" Text="Действия с сетевым диском" FontWeight="Bold" Foreground="#0F172A" FontSize="13" Margin="0,0,0,10"/>
                                <UniformGrid Columns="4">
                                    <Button x:Name="BtnConnect" Content="Подключить" Style="{StaticResource PrimaryBtn}" Margin="0,0,6,0"/>
                                    <Button x:Name="BtnReconnect" Content="Переподключить" Style="{StaticResource PrimaryBtn}" Background="#059669" Margin="3,0,3,0"/>
                                    <Button x:Name="BtnRemove" Content="Удалить диск" Style="{StaticResource PrimaryBtn}" Background="#E11D48" Margin="3,0,3,0"/>
                                    <Button x:Name="BtnOpenExplorer" Tag="SecBtn" Content="Открыть папку" Style="{StaticResource SecondaryBtn}" Margin="6,0,0,0"/>
                                </UniformGrid>
                            </StackPanel>
                        </Border>

                        <Border Tag="Card" Style="{StaticResource CardBorder}">
                            <StackPanel>
                                <Grid>
                                    <TextBlock Tag="H1" Text="Состояние и квота хранилища" FontWeight="Bold" Foreground="#0F172A" FontSize="13"/>
                                    <TextBlock x:Name="TxtQuotaSummary" Tag="Muted" Text="Подключите диск для просмотра объёма" HorizontalAlignment="Right" Foreground="#475569" FontSize="12"/>
                                </Grid>
                                <ProgressBar x:Name="BarQuota" Height="10" Minimum="0" Maximum="100" Value="0" Margin="0,10,0,4" Foreground="#1868F8" Background="#E2E8F0"/>
                                <TextBlock Tag="Muted" Text="Шифрование канала: WireGuard MeshNet + SMB3 Signing" Foreground="#64748B" FontSize="11"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>
            </TabItem>

            <TabItem x:Name="TabDiag" Header="Мастер решения проблем" Style="{StaticResource ReaneTabItem}">
                <Grid Margin="0,6,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>
                    <Border Tag="Card" Grid.Row="0" Style="{StaticResource CardBorder}" Margin="0,0,0,10" Padding="14">
                        <Grid>
                            <StackPanel>
                                <TextBlock Tag="H1" Text="Автоматическая 8-шаговая диагностика и самоисправление" FontWeight="Bold" FontSize="13" Foreground="#0F172A"/>
                                <TextBlock Tag="Muted" Text="Проверяет подпись Trust, NetBird wt0, DNS, TCP 445, SMB3, Firewall и ошибки 67 / 85 / 1219" FontSize="11.5" Foreground="#64748B" Margin="0,2,0,0"/>
                            </StackPanel>
                            <Button x:Name="BtnRunDiag" Content="Запустить диагностику" Style="{StaticResource PrimaryBtn}" HorizontalAlignment="Right" VerticalAlignment="Center"/>
                        </Grid>
                    </Border>
                    <Border Tag="Card" Grid.Row="1" Style="{StaticResource CardBorder}" Padding="10">
                        <TextBox x:Name="TxtDiagOutput" Tag="KeepDark" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                                 FontFamily="Consolas" FontSize="12" BorderThickness="0" Background="#0F172A" Foreground="#E2E8F0" Padding="12"
                                 Text="Нажмите «Запустить диагностику», чтобы проверить все 8 звеньев подключения и автоматически исправить типовые сбои."/>
                    </Border>
                    <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
                        <Button x:Name="BtnCopyReport" Tag="SecBtn" Content="Скопировать отчёт (без паролей)" Style="{StaticResource SecondaryBtn}" Margin="0,0,8,0"/>
                        <Button x:Name="BtnOpenSupport" Tag="SecBtn" Content="Открыть REANE Support" Style="{StaticResource SecondaryBtn}"/>
                    </StackPanel>
                </Grid>
            </TabItem>

            <TabItem x:Name="TabPrep" Header="Подготовка Windows" Style="{StaticResource ReaneTabItem}">
                <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,6,0,0">
                    <StackPanel>
                        <Border Tag="Card" Style="{StaticResource CardBorder}" Margin="0,0,0,12">
                            <StackPanel>
                                <TextBlock Tag="H1" Text="Одноразовая системная подготовка Windows для REANE MeshNet SMB3" FontWeight="Bold" FontSize="13.5" Foreground="#0F172A"/>
                                <TextBlock Tag="Muted" Text="При нажатии кнопки система запросит подтверждение Администратора (UAC) — это безопасно и устраняет «красный крест» навсегда." FontSize="11.5" Foreground="#64748B" Margin="0,3,0,12" TextWrapping="Wrap"/>
                                <CheckBox x:Name="ChkPrepCa" Tag="Check" Content="Установить корневой сертификат REANE Ecosystem Trust Root CA (нативное доверие подписям)" IsChecked="True" Margin="0,4" FontSize="12.5"/>
                                <CheckBox x:Name="ChkPrepLinked" Tag="Check" Content="Включить EnableLinkedConnections=1 (общая видимость сетевых дисков в Проводнике и UAC)" IsChecked="True" Margin="0,4" FontSize="12.5"/>
                                <CheckBox x:Name="ChkPrepSmb" Tag="Check" Content="Оптимизировать службу LanmanWorkstation (SMB3 Авто + защита от обрыва по простою)" IsChecked="True" Margin="0,4" FontSize="12.5"/>
                                <CheckBox x:Name="ChkPrepFw" Tag="Check" Content="Создать Zero-Trust правило Windows Firewall: разрешить TCP 445 строго в 100.76.0.0/16" IsChecked="True" Margin="0,4" FontSize="12.5"/>
                                <CheckBox x:Name="ChkPrepTask" Tag="Check" Content="Настроить авто-переподключение диска после перезагрузки/входа (ожидание NetBird wt0)" IsChecked="True" Margin="0,4" FontSize="12.5"/>
                                <Button x:Name="BtnRunPrep" Content="Выполнить подготовку Windows (UAC)" Style="{StaticResource PrimaryBtn}" HorizontalAlignment="Left" Margin="0,14,0,0"/>
                            </StackPanel>
                        </Border>
                        <Border Tag="Card" Style="{StaticResource CardBorder}" Padding="10">
                            <TextBox x:Name="TxtPrepOutput" Tag="KeepDark" IsReadOnly="True" TextWrapping="Wrap" Height="130" VerticalScrollBarVisibility="Auto"
                                     FontFamily="Consolas" FontSize="11.5" BorderThickness="0" Background="#0F172A" Foreground="#A7F3D0" Padding="10"
                                     Text="Готово к запуску подготовки Windows..."/>
                        </Border>
                    </StackPanel>
                </ScrollViewer>
            </TabItem>

            <TabItem x:Name="TabTrust" Header="Паспорт REANE Trust" Style="{StaticResource ReaneTabItem}">
                <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,6,0,0">
                    <StackPanel>
                        <Border Tag="Card" Style="{StaticResource CardBorder}" Margin="0,0,0,12">
                            <StackPanel>
                                <TextBlock Tag="H1" Text="Криптографическая верификация и контроль обновлений" FontWeight="Bold" FontSize="14" Foreground="#0F172A"/>
                                <TextBlock Tag="Muted" Text="Скрипт подписан официальным центром подписи кода REANE Code Signing Authority (Authenticode SIP + RFC 3161 TSA) и зарегистрирован в каталоге REANE Trust (VRF-SW-MD2026)." Foreground="#64748B" FontSize="12" Margin="0,3,0,12" TextWrapping="Wrap"/>
                                <TextBox x:Name="TxtTrustDetails" Tag="TrustBox" IsReadOnly="True" TextWrapping="Wrap" Height="185" FontFamily="Consolas" FontSize="12"
                                         Background="#F8FAFC" Foreground="#0F172A" BorderBrush="#E2E8F0" BorderThickness="1" Padding="12" VerticalScrollBarVisibility="Auto"/>
                                <Border x:Name="CardUpdateBanner" Tag="UpdateCard" Background="#EFF6FF" BorderBrush="#BFDBFE" BorderThickness="1" CornerRadius="10" Padding="12,10" Margin="0,12,0,0">
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <StackPanel Grid.Column="0" VerticalAlignment="Center">
                                            <TextBlock Tag="H1" Text="Проверка актуальности релизов REANE Trust" FontWeight="Bold" FontSize="12.5" Foreground="#0F172A"/>
                                            <TextBlock x:Name="TxtUpdateStatus" Tag="Muted" Text="Текущая версия: v3.1.0 · Нажмите «Проверить обновления» для сверки с trust.reane.com.ua" FontSize="11.5" Foreground="#475569" TextWrapping="Wrap" Margin="0,2,10,0"/>
                                        </StackPanel>
                                        <Button x:Name="BtnCheckUpdate" Grid.Column="1" Content="🔄 Проверить обновления" Style="{StaticResource PrimaryBtn}" Padding="12,8" VerticalAlignment="Center"/>
                                    </Grid>
                                </Border>
                                <StackPanel Orientation="Horizontal" Margin="0,12,0,0">
                                    <Button x:Name="BtnOpenTrust" Content="Каталог релизов REANE Trust" Style="{StaticResource PrimaryBtn}" Margin="0,0,8,0"/>
                                    <Button x:Name="BtnCopySha" Tag="SecBtn" Content="Копировать SHA-256" Style="{StaticResource SecondaryBtn}"/>
                                </StackPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>
            </TabItem>
        </TabControl>

        <Border x:Name="FooterBar" Tag="KeepDark" Grid.Row="2" Background="#0F172A" Padding="16,9">
            <Grid>
                <TextBlock x:Name="TxtStatusBar" Text="Готово к работе · REANE MeshNet Zero-Trust SMB3 v3.1" Foreground="#E2E8F0" FontSize="12" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="TxtFooterRight" Text="REANE Trust Verified" HorizontalAlignment="Right" Foreground="#38BDF8" FontSize="11.5" FontWeight="SemiBold"/>
            </Grid>
        </Border>
    </Grid>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader($xaml)
    $win = [Windows.Markup.XamlReader]::Load($reader)

    $ctrl = @{}
    foreach ($n in @(
        "HeaderBar","FooterBar","TxtHeaderSubtitle","TxtBadgeNetBird","TxtBadgeSmb","TxtBadgeTrust","BtnToggleTheme",
        "MainTabs","TabDrive","TabDiag","TabPrep","TabTrust",
        "CmbDrive","BtnRefreshDrives","TxtDriveHint","TxtLoginInfo","PwdBox","BtnPastePwd","ChkSaveVault","TxtVaultState",
        "BtnConnect","BtnReconnect","BtnRemove","BtnOpenExplorer","TxtQuotaSummary","BarQuota",
        "BtnRunDiag","TxtDiagOutput","BtnCopyReport","BtnOpenSupport",
        "ChkPrepCa","ChkPrepLinked","ChkPrepSmb","ChkPrepFw","ChkPrepTask","BtnRunPrep","TxtPrepOutput",
        "TxtTrustDetails","CardUpdateBanner","TxtUpdateStatus","BtnCheckUpdate","BtnOpenTrust","BtnCopySha",
        "TxtStatusBar","TxtFooterRight"
    )) {
        $ctrl[$n] = $win.FindName($n)
    }

    $Script:LastDiagReport = ""
    $Script:LastSha256 = ""
    $Script:CurrentTheme = Get-ReaneSavedTheme

    $applyTheme = {
        param([string]$ThemeName)
        $isDark = ($ThemeName -eq "Dark")
        $Script:CurrentTheme = if ($isDark) { "Dark" } else { "Light" }

        $winBg     = if ($isDark) { "#0B1224" } else { "#F1F5F9" }
        $cardBg    = if ($isDark) { "#111C33" } else { "#FFFFFF" }
        $cardBd    = if ($isDark) { "#1E293B" } else { "#E2E8F0" }
        $h1Fg      = if ($isDark) { "#F1F5F9" } else { "#0F172A" }
        $mutedFg   = if ($isDark) { "#94A3B8" } else { "#64748B" }
        $checkFg   = if ($isDark) { "#E2E8F0" } else { "#1E293B" }
        $secBg     = if ($isDark) { "#1E293B" } else { "#FFFFFF" }
        $secFg     = if ($isDark) { "#F1F5F9" } else { "#0F172A" }
        $secBd     = if ($isDark) { "#334155" } else { "#CBD5E1" }
        $trustBg   = if ($isDark) { "#0F172A" } else { "#F8FAFC" }
        $trustFg   = if ($isDark) { "#E2E8F0" } else { "#0F172A" }
        $trustBd   = if ($isDark) { "#334155" } else { "#E2E8F0" }
        $updBg     = if ($isDark) { "#172554" } else { "#EFF6FF" }
        $updBd     = if ($isDark) { "#1D4ED8" } else { "#BFDBFE" }
        $tabFg     = if ($isDark) { "#CBD5E1" } else { "#475569" }
        $tabBg     = if ($isDark) { "#111C33" } else { "#E2E8F0" }
        $tabBd     = if ($isDark) { "#1E293B" } else { "#CBD5E1" }
        $barBg     = if ($isDark) { "#1E293B" } else { "#E2E8F0" }
        $pwdBg     = if ($isDark) { "#0F172A" } else { "#FFFFFF" }
        $pwdFg     = if ($isDark) { "#F8FAFC" } else { "#0F172A" }
        $pwdBd     = if ($isDark) { "#334155" } else { "#CBD5E1" }

        $win.Background = & $toBrush $winBg
        $ctrl["BarQuota"].Background = & $toBrush $barBg
        $ctrl["PwdBox"].Background = & $toBrush $pwdBg
        $ctrl["PwdBox"].Foreground = & $toBrush $pwdFg
        $ctrl["PwdBox"].BorderBrush = & $toBrush $pwdBd
        $ctrl["BtnToggleTheme"].Content = if ($isDark) { "☀ Светлая" } else { "🌙 Тёмная" }

        foreach ($tk in @("TabDrive","TabDiag","TabPrep","TabTrust")) {
            $ti = $ctrl[$tk]
            if ($ti) {
                $ti.Background = & $toBrush $tabBg
                $ti.BorderBrush = & $toBrush $tabBd
                $ti.Foreground = & $toBrush $tabFg
            }
        }

        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($win)
        while ($queue.Count -gt 0) {
            $node = $queue.Dequeue()
            if (-not ($node -is [System.Windows.DependencyObject])) { continue }
            $tag = ""
            if ($node.PSObject.Properties["Tag"] -and $null -ne $node.Tag) { $tag = [string]$node.Tag }
            if ($tag -eq "KeepDark") { continue }

            switch ($tag) {
                "Card" {
                    $node.Background = & $toBrush $cardBg
                    $node.BorderBrush = & $toBrush $cardBd
                }
                "H1" { $node.Foreground = & $toBrush $h1Fg }
                "Muted" { $node.Foreground = & $toBrush $mutedFg }
                "Check" { $node.Foreground = & $toBrush $checkFg }
                "SecBtn" {
                    $node.Background = & $toBrush $secBg
                    $node.Foreground = & $toBrush $secFg
                    $node.BorderBrush = & $toBrush $secBd
                }
                "TrustBox" {
                    $node.Background = & $toBrush $trustBg
                    $node.Foreground = & $toBrush $trustFg
                    $node.BorderBrush = & $toBrush $trustBd
                }
                "UpdateCard" {
                    $node.Background = & $toBrush $updBg
                    $node.BorderBrush = & $toBrush $updBd
                }
            }

            foreach ($ch in [System.Windows.LogicalTreeHelper]::GetChildren($node)) {
                if ($ch -is [System.Windows.DependencyObject]) { $queue.Enqueue($ch) }
            }
        }
    }

    $setStatus = {
        param([string]$Msg, [string]$HexColor = "#E2E8F0")
        $ctrl["TxtStatusBar"].Text = $Msg
        try { $ctrl["TxtStatusBar"].Foreground = & $toBrush $HexColor } catch {}
    }

    $refreshAll = {
        $ctrl["TxtHeaderSubtitle"].Text = "\\$($Script:Cfg.PrimaryHost)\$($Script:Cfg.ShareName)  ·  Логин: $($Script:Cfg.Username)  ·  Zero-Trust SMB3"
        $ctrl["TxtLoginInfo"].Text = "Логин: $($Script:Cfg.Username)  (пароль не хранится в файле скрипта)"

        $nb = Get-ReaneNetBirdStatus
        if ($nb.Wt0Up) {
            $ctrl["TxtBadgeNetBird"].Text = "● NetBird $($nb.Wt0Ip)"
            $ctrl["TxtBadgeNetBird"].Foreground = & $toBrush "#4ADE80"
        } else {
            $ctrl["TxtBadgeNetBird"].Text = "● NetBird OFFLINE"
            $ctrl["TxtBadgeNetBird"].Foreground = & $toBrush "#F87171"
        }

        $p445 = Test-ReaneTcpPort -TargetHost $Script:Cfg.FallbackIP -Port 445 -TimeoutMs 1800
        if ($p445) {
            $ctrl["TxtBadgeSmb"].Text = "● SMB3 :445 OK"
            $ctrl["TxtBadgeSmb"].Foreground = & $toBrush "#4ADE80"
        } else {
            $ctrl["TxtBadgeSmb"].Text = "● SMB3 :445 НЕТ СВЯЗИ"
            $ctrl["TxtBadgeSmb"].Foreground = & $toBrush "#F87171"
        }

        $tr = Get-ReaneTrustInfo
        $Script:LastSha256 = $tr.Sha256
        if ($tr.IsValid) {
            $ctrl["TxtBadgeTrust"].Text = "✓ Trust: VALID"
            $ctrl["TxtBadgeTrust"].Foreground = & $toBrush "#34D399"
            $ctrl["TxtFooterRight"].Text = "Authenticode Valid · REANE Trust TSA"
        } elseif ($tr.IsReaneSigner) {
            $ctrl["TxtBadgeTrust"].Text = "▲ Trust: Установите Root CA"
            $ctrl["TxtBadgeTrust"].Foreground = & $toBrush "#FBBF24"
            $ctrl["TxtFooterRight"].Text = "Подпись REANE цела · Установите Root CA"
        } else {
            $ctrl["TxtBadgeTrust"].Text = "✕ Подпись: $($tr.Status)"
            $ctrl["TxtBadgeTrust"].Foreground = & $toBrush "#F87171"
            $ctrl["TxtFooterRight"].Text = "Статус подписи: $($tr.Status)"
        }

        $ctrl["TxtTrustDetails"].Text = (
            "Версия мастера              : v$($Script:Cfg.Version)  (ID: $($Script:Cfg.ArtifactId))`r`n" +
            "Статус Windows Authenticode : $($tr.Status)`r`n" +
            "Издатель (Signer)           : $($tr.Signer)`r`n" +
            "Корневой центр (Issuer)     : $($tr.Issuer)`r`n" +
            "Штамп времени (RFC 3161 TSA): $($tr.Timestamp)`r`n" +
            "Отпечаток сертификата       : $($tr.Thumbprint)`r`n" +
            "SHA-256 скрипта             : $($tr.Sha256)`r`n" +
            "Сгенерирован                : $($Script:Cfg.GeneratedUtc)`r`n" +
            "Файл                        : $($tr.FilePath)"
        )

        $cat = Get-ReaneDriveCatalog
        $best = Get-ReaneBestDriveLetter
        $ctrl["CmbDrive"].Items.Clear()
        $selIdx = 0
        $i = 0
        foreach ($it in $cat) {
            [void]$ctrl["CmbDrive"].Items.Add($it)
            if ($it.Letter -eq $best) { $selIdx = $i }
            $i++
        }
        $ctrl["CmbDrive"].DisplayMemberPath = "Display"
        if ($ctrl["CmbDrive"].Items.Count -gt 0) { $ctrl["CmbDrive"].SelectedIndex = $selIdx }

        $ours = $cat | Where-Object { $_.IsOurShare } | Select-Object -First 1
        if ($ours) {
            $ctrl["TxtDriveHint"].Text = "Найден наш диск: $($ours.Letter):"
            $q = Get-ReaneDriveQuota -Letter $ours.Letter
            if ($q.Ok) {
                $ctrl["TxtQuotaSummary"].Text = "Занято $($q.UsedGB) ГБ из $($q.TotalGB) ГБ ($($q.Percent)%) · Свободно $($q.FreeGB) ГБ"
                $ctrl["BarQuota"].Value = [double]$q.Percent
            } else {
                $ctrl["TxtQuotaSummary"].Text = "Диск $($ours.Letter): отключён — нажмите «Переподключить»"
                $ctrl["BarQuota"].Value = 0
            }
        } else {
            $ctrl["TxtDriveHint"].Text = "Рекомендуемая свободная: ${best}:"
            $ctrl["TxtQuotaSummary"].Text = "Диск ещё не подключён"
            $ctrl["BarQuota"].Value = 0
        }

        if (Test-ReaneVaultCreds) {
            $ctrl["TxtVaultState"].Text = "✓ Учётные данные $($Script:Cfg.Username) уже сохранены в Windows Vault (пароль можно не вводить)"
            $ctrl["TxtVaultState"].Foreground = & $toBrush "#059669"
        } else {
            $ctrl["TxtVaultState"].Text = "Введите пароль 1 раз — он безопасно сохранится в Windows Vault (DPAPI)"
            $ctrl["TxtVaultState"].Foreground = & $toBrush "#64748B"
        }
    }

    $getSelectedLetter = {
        $sel = $ctrl["CmbDrive"].SelectedItem
        if ($sel) { return [string]$sel.Letter }
        return $Script:Cfg.PreferredDrive
    }

    $ctrl["BtnRefreshDrives"].Add_Click({ & $refreshAll; & $setStatus "Список дисков и статусы обновлены." "#38BDF8" })

    $ctrl["BtnPastePwd"].Add_Click({
        try {
            $clip = Get-Clipboard -Raw -ErrorAction SilentlyContinue
            if ($clip) {
                $ctrl["PwdBox"].Password = $clip.Trim()
                & $setStatus "Пароль вставлен из буфера обмена (скрыт)." "#38BDF8"
            }
        } catch {}
    })

    $ctrl["BtnConnect"].Add_Click({
        $L = & $getSelectedLetter
        $pwd = $ctrl["PwdBox"].Password
        $save = [bool]$ctrl["ChkSaveVault"].IsChecked
        & $setStatus "Подключаю диск ${L}: к \\$($Script:Cfg.PrimaryHost)\$($Script:Cfg.ShareName)..." "#FBBF24"
        $res = Invoke-ReaneConnect -Letter $L -PlainPassword $pwd -SaveToVault $save -OpenExplorer $true
        $ctrl["PwdBox"].Clear()
        & $refreshAll
        if ($res.Ok) {
            & $setStatus $res.Message "#4ADE80"
        } else {
            & $setStatus $res.Message "#F87171"
            [System.Windows.MessageBox]::Show($res.Message, "REANE MeshDrive", "OK", "Warning") | Out-Null
        }
    })

    $ctrl["BtnReconnect"].Add_Click({
        $L = & $getSelectedLetter
        $pwd = $ctrl["PwdBox"].Password
        & $setStatus "Переподключаю и чищу кэш сессий для ${L}:..." "#FBBF24"
        $res = Invoke-ReaneReconnect -Letter $L -PlainPassword $pwd
        $ctrl["PwdBox"].Clear()
        & $refreshAll
        if ($res.Ok) {
            & $setStatus $res.Message "#4ADE80"
        } else {
            & $setStatus $res.Message "#F87171"
            [System.Windows.MessageBox]::Show($res.Message, "REANE MeshDrive", "OK", "Warning") | Out-Null
        }
    })

    $ctrl["BtnRemove"].Add_Click({
        $L = & $getSelectedLetter
        $ans = [System.Windows.MessageBox]::Show(
            "Полностью удалить сетевой диск ${L}: из Windows, очистить реестр Проводника, задачу автоподключения и удалить сохранённый пароль из Windows Vault?",
            "Удаление диска REANE MeshNet", "YesNo", "Question"
        )
        if ($ans -ne "Yes") { return }
        $res = Invoke-ReaneRemove -Letter $L -PurgeVault $true
        & $refreshAll
        & $setStatus $res.Message "#4ADE80"
    })

    $ctrl["BtnOpenExplorer"].Add_Click({
        $L = & $getSelectedLetter
        if (Test-Path "${L}:\" -ErrorAction SilentlyContinue) {
            Start-Process explorer.exe "${L}:\"
        } else {
            & $setStatus "Диск ${L}: сейчас не подключён." "#FBBF24"
        }
    })

    $ctrl["BtnRunDiag"].Add_Click({
        & $setStatus "Выполняется 8-шаговая диагностика..." "#FBBF24"
        $diag = Invoke-ReaneTroubleshoot
        $Script:LastDiagReport = $diag.Report
        $lines = @()
        foreach ($s in $diag.Steps) {
            $icon = switch ($s.State) { "OK" { "✓" } "FIXED" { "★" } "WARN" { "▲" } default { "✕" } }
            $lines += ("{0} [{1}] [{2,-5}] {3}`r`n    {4}" -f $icon, $s.Num, $s.State, $s.Title, $s.Detail)
        }
        $ctrl["TxtDiagOutput"].Text = ($lines -join "`r`n`r`n")
        & $refreshAll
        & $setStatus "Диагностика завершена. При необходимости скопируйте отчёт для REANE Support." "#4ADE80"
    })

    $ctrl["BtnCopyReport"].Add_Click({
        if (-not $Script:LastDiagReport) {
            $diag = Invoke-ReaneTroubleshoot
            $Script:LastDiagReport = $diag.Report
        }
        try { Set-Clipboard -Value $Script:LastDiagReport; & $setStatus "Безопасный отчёт (без паролей) скопирован в буфер обмена." "#4ADE80" } catch {}
    })

    $ctrl["BtnOpenSupport"].Add_Click({ Start-Process $Script:Cfg.SupportUrl })
    $ctrl["BtnOpenTrust"].Add_Click({ Start-Process $Script:Cfg.ReleasesPageUrl })
    $ctrl["BtnCopySha"].Add_Click({
        if ($Script:LastSha256) {
            try { Set-Clipboard -Value $Script:LastSha256; & $setStatus "SHA-256 скопирован в буфер обмена." "#4ADE80" } catch {}
        }
    })

    $ctrl["BtnToggleTheme"].Add_Click({
        $next = if ($Script:CurrentTheme -eq "Dark") { "Light" } else { "Dark" }
        & $applyTheme $next
        Save-ReaneTheme -ThemeName $next
        $lbl = if ($next -eq "Dark") { "тёмная" } else { "светлая" }
        & $setStatus "Включена $lbl тема оформления REANE MeshDrive." "#38BDF8"
    })

    $ctrl["BtnCheckUpdate"].Add_Click({
        & $setStatus "Сверяю версию с каталогом REANE Trust ($($Script:Cfg.ArtifactId))..." "#FBBF24"
        $u = Test-ReaneMeshDriveUpdate
        $ctrl["TxtUpdateStatus"].Text = $u.Message
        if (-not $u.Ok -or $u.Status -eq "REVOKED") {
            $ctrl["TxtUpdateStatus"].Foreground = & $toBrush "#F87171"
            & $setStatus $u.Message "#F87171"
        } elseif ($u.UpdateAvailable) {
            $ctrl["TxtUpdateStatus"].Foreground = & $toBrush "#F59E0B"
            & $setStatus $u.Message "#FBBF24"
            $ask = [System.Windows.MessageBox]::Show(
                "$($u.Message)`r`n`r`n$($u.Description)`r`n`r`nОткрыть страницу релизов REANE Trust для загрузки обновления?",
                "Обновление REANE MeshDrive Manager", "YesNo", "Information"
            )
            if ($ask -eq "Yes") { Start-Process $u.DownloadUrl }
        } else {
            $ctrl["TxtUpdateStatus"].Foreground = & $toBrush "#10B981"
            & $setStatus $u.Message "#4ADE80"
        }
    })

    $ctrl["BtnRunPrep"].Add_Click({
        $L = & $getSelectedLetter
        if (-not (Test-ReaneIsAdmin)) {
            & $setStatus "Запрашиваю UAC для системной подготовки Windows..." "#FBBF24"
            $skipFlag = if (-not [bool]$ctrl["ChkPrepTask"].IsChecked) { " -SkipAutoTask" } else { "" }
            try {
                Start-Process powershell.exe -ArgumentList ("-STA -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ElevatedPrep -DriveLetter $L$skipFlag") -Verb RunAs -Wait
                $ctrl["TxtPrepOutput"].Text = "Системная подготовка Windows выполнена в привилегированном окне (UAC).`r`nОбновляю статус подписи REANE Trust и параметров..."
                & $refreshAll
                & $setStatus "Подготовка Windows завершена!" "#4ADE80"
            } catch {
                & $setStatus "Запрос UAC отменён пользователем." "#FBBF24"
            }
            return
        }
        $p = Invoke-ReanePrepareWindows -Letter $L `
            -InstallRootCa ([bool]$ctrl["ChkPrepCa"].IsChecked) `
            -EnableLinkedConn ([bool]$ctrl["ChkPrepLinked"].IsChecked) `
            -ConfigureSmb ([bool]$ctrl["ChkPrepSmb"].IsChecked) `
            -ConfigureFirewall ([bool]$ctrl["ChkPrepFw"].IsChecked) `
            -InstallAutoTask ([bool]$ctrl["ChkPrepTask"].IsChecked)
        $ctrl["TxtPrepOutput"].Text = ($p.Log -join "`r`n")
        & $refreshAll
        & $setStatus "Подготовка Windows успешно выполнена!" "#4ADE80"
    })

    & $applyTheme $Script:CurrentTheme

    $win.Add_ContentRendered({
        & $refreshAll
        if ($ElevatedPrep) {
            $ctrl["MainTabs"].SelectedIndex = 2
            $L = $Script:Cfg.PreferredDrive
            $p = Invoke-ReanePrepareWindows -Letter $L -InstallAutoTask (-not $SkipAutoTask)
            $ctrl["TxtPrepOutput"].Text = ($p.Log -join "`r`n")
            & $refreshAll
            & $setStatus "Подготовка Windows (UAC) завершена! Можно закрыть окно или перейти на вкладку подключения." "#4ADE80"
        }
    })

    [void]$win.ShowDialog()
}

# ==============================================================================
# 4. ENTRYPOINT DISPATCHER
# ==============================================================================

if ($Action -eq "Reconnect") {
    $r = Invoke-ReaneReconnect -Letter $Script:Cfg.PreferredDrive -WaitForWt0 $Quiet
    if (-not $Quiet) { Write-Host $r.Message }
    exit $(if ($r.Ok) { 0 } else { 1 })
}
if ($Action -eq "Remove") {
    $r = Invoke-ReaneRemove -Letter $Script:Cfg.PreferredDrive -PurgeVault $true
    if (-not $Quiet) { Write-Host $r.Message }
    exit 0
}
if ($Action -eq "Diagnose") {
    $d = Invoke-ReaneTroubleshoot
    if (-not $Quiet) { Write-Host $d.Report }
    exit 0
}
if ($Action -eq "VerifyTrust") {
    $t = Get-ReaneTrustInfo
    if (-not $Quiet) { $t | Format-List }
    exit $(if ($t.IsValid) { 0 } else { 2 })
}
if ($Action -eq "CheckUpdate") {
    $u = Test-ReaneMeshDriveUpdate
    if (-not $Quiet) { $u | Format-List }
    exit $(if ($u.Ok -and $u.Verified) { 0 } else { 1 })
}
if ($ElevatedPrep -and $CLI) {
    $p = Invoke-ReanePrepareWindows -Letter $Script:Cfg.PreferredDrive -InstallAutoTask (-not $SkipAutoTask)
    foreach ($l in $p.Log) { Write-Host $l }
    exit 0
}

if ($CLI -or -not [Environment]::UserInteractive) {
    Start-ReaneCliMode
    exit 0
}

if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne "STA") {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $extra = if ($ElevatedPrep) { " -ElevatedPrep" } else { "" }
        Start-Process powershell.exe -ArgumentList ("-STA -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -DriveLetter $($Script:Cfg.PreferredDrive)$extra")
        exit 0
    } else {
        Start-ReaneCliMode
        exit 0
    }
}

try {
    Start-ReaneWpfGui
} catch {
    Write-Host "[WARN] Графический интерфейс WPF недоступен ($($_.Exception.Message)). Переключаюсь в консольный режим..." -ForegroundColor Yellow
    Start-ReaneCliMode
}

# SIG # Begin signature block
# MIIZ2AYJKoZIhvcNAQcCoIIZyTCCGcUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBFMsQxX9UobXQ3
# 3qwR1zd3sxsrAS5YmzQ7xI1sCwt0zKCCClAwggSiMIICiqADAgECAhR0IShiXLNp
# 5sbLQLvKxXosNcAvfDANBgkqhkiG9w0BAQsFADBrMQswCQYDVQQGEwJVQTEWMBQG
# A1UECgwNUkVBTkUgTmV0d29yazEcMBoGA1UECwwTUkVBTkUgVHJ1c3QgTmV0d29y
# azEmMCQGA1UEAwwdUkVBTkUgRWNvc3lzdGVtIFRydXN0IFJvb3QgQ0EwHhcNMjYx
# MDI0MTE0OTE1WhcNMzExMDIzMTE1NDE1WjB0MQswCQYDVQQGEwJVQTEWMBQGA1UE
# CgwNUkVBTkUgTmV0d29yazElMCMGA1UECwwcUkVBTkUgQ29kZSBTaWduaW5nIEF1
# dGhvcml0eTEmMCQGA1UEAwwdUkVBTkUgT2ZmaWNpYWwgUmVsZWFzZSBTaWduZXIw
# ggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC8yenxQuDJaHepA/Vh2IQK
# 8c9H5/2xnevFMyWPZQUGvHzgs5tMSSXujgD/pLy5+8m2omTiRG9glcRZvrDJJ/28
# qr5TuBVwlagw4p6gdGaDM1GKR6c4nkn7FOLFbuHAc/2LTb7f0tDAH78hK6vBToRi
# FnnG6BiAp02MvhtfKw9fwlJOFyn9L62UcqeEhquHn0XPjx3HDgCJpifAAtfIZnZm
# 6bJTzof2/OzjDQ4Nbpfmdg6iCWkxvYB76zW3yVBbEBThH9KiS7xX1nlKLog+NnQH
# Mc1sf+4yKUAXE+TaceJqo872VtNv1yRR35Zi5S4FiI+BdQpKRVDcFlykMboJ/sAB
# AgMBAAGjNTAzMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAzAM
# BgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4ICAQDFh++dsEFHtQYCqf24gFOR
# lViP+uIsrGEbB/3Gi8lJI5qhH/dRJwfLbYiHkLeedaBXz7RvdLZCO2L6r5PY9lP4
# KNk8guEun7tNPvGTlWADQwyvkS4UxozQBixSVkFj6+tMpY3XH58nFJbqq0O/WvyQ
# DJfHuDqsdI0WlaH7hPX+iPn860DG55Gts9HmYS2XTcGXK/Q5OdqBKwrMG4bDcr+1
# xWz4/bU8AMPxo1E6WmxUBZ6/NQzBtbTaz0vy3INc5SQdzevL8MREHkqY1uBOb9i5
# r4iVRW9takJFUnxkw7GItKg4d2Zc5MFqXDsTXPH++/tPWcFvMhhNoscCiNxd05nx
# YbtfMK7OgG/DaBup3xqRBiHTKNS3gWRIsfo+8nELtXc7rLMynrNmATjVIRJPQOfn
# XsWK9EQKCl3pA9rx+m+V+PgcamgFD7my+cGGbH3zJpe60RNB2Y9wysVK+a5Ntybw
# oBwd8JBhRKO2Qg/dZYSnzY2wPpob8VH5wUX84AOv6DcqcEZyRloYb8ZK432oL+fh
# k7+0mzKEYMytl/Siji5CNNOdBNwUdtajUVd2khMAfTBeBfR5F0jqniMwk99N3eA1
# pPCJmz8sI7yPotEAPEAPt5Tw6yIQuoreZntG2Og8Sr9mNB39eZzqrncycIiPcQI1
# EXuv5xUpA6ceaapdn4FRwTCCBaYwggOOoAMCAQICFFRn8VLTHYxXFyCUXywW1a9H
# dEfEMA0GCSqGSIb3DQEBCwUAMGsxCzAJBgNVBAYTAlVBMRYwFAYDVQQKDA1SRUFO
# RSBOZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBOZXR3b3JrMSYwJAYDVQQD
# DB1SRUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQTAeFw0yNjEwMTcwODI5NTVa
# Fw0zNjEwMTQwODM0NTVaMGsxCzAJBgNVBAYTAlVBMRYwFAYDVQQKDA1SRUFORSBO
# ZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBOZXR3b3JrMSYwJAYDVQQDDB1S
# RUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQTCCAiIwDQYJKoZIhvcNAQEBBQAD
# ggIPADCCAgoCggIBAM/bhAzrB2wGPakPylox/ThfwQc0vY1Qg3QJxqe/yB2y7LLC
# VzXaEiMmrgtDyDqtS4qApMOW5GumNMDS/CvPQqGfKphN/jZX6XJuudkdacHOvXcd
# l95ie6gQCEH2UxYGlpANyc5AuLjb8FUHSewYMO4Nu28FENl8uh+l7838X1ZuIvyE
# y0Cyvi4NQ0FzYJq7dWO/1Txwiq2747cwLmikS+3iozU8xiSVd0Ob5KvWdbmd8vyL
# 1y3b/QhegpYYLl5V3XFIfJmoCiDO+oN2YgXH4vm0mSsVdHkm+r4Of+17aqBiznYn
# 0S7TujnI7n1zpkpJiw3C5teR9/qg/haiF7Vi+5Dl8Exp4TS+q7t1RKyOpF4ZF887
# uSkCJ3B7g6uey53sEiz8+VNznuF5PAe9+9jxdH9EPHuL1bFuaS8fxZqInod/mgdl
# UR6Iosb9QTKYgMpr8nYGCBSw4AMS86FXw05WIx4Vy6Av8Fwqj16QFvU0B1LHkLOX
# vAQU4vuYE0NaNKRTNbu5m0Fdbx5NQwmoo1eBy/c2ibPqDkc2pVWzw2hyeZQJtZ1K
# CZJAQy5K/l2n96kOK+mBpiPHDPvQLpyVwFS5Y9vIDDAQLFwGHckWiNzVC60EefFL
# QQ8hr97ufTrQZdDiwZ5qj9CSQuhINpMERiEwK/H2efcjw6jcstLcpFoSx6RvAgMB
# AAGjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQW
# BBQSAB7DLfubarbnEKhVNpZ/hoV+gjANBgkqhkiG9w0BAQsFAAOCAgEAGHvjGuwo
# j82n5vNvTtor3ZkYp5KNBcqR5N0mjgSzOWuNOvSoVbovvIru1YE754lyPXIVySD6
# ByJqEFg4EpEa/SdY9y5zAw7Cj8xRJ31qh7YORXvksqRF9UKTo2+WpApb0Q6QSKew
# GHHc1Em0Fy6sl9dvVefAlPUpJdH+Q6fkiwuRiIzjdqArsm1Djjd0cRpz1gN52DlI
# ZEBqnSeM+KYfC8hc4SRc9GdwdRq1COUs0lFuOXgYhi887u9XtCNs7f4qD5cZL+Pi
# mjHzdrpTdxL+YS9PQJwtMsJgtUk3A27d6tGVIFcZZGMefRPBq61DvdMIg/sd17lX
# jpjVc/DbkDR02j5KNHLzuJSpU2iHR1oWkG3Z1LDg15u0yAYlQABi3Is4WWOPrd7A
# PO1U1vl35a+T6n5jvLVNkt8gDm8cghxsFpbyZRUNNwYUQHiBGbPuyexCUE3lB4HC
# QhEFU3V/368hQ1mIjDJHdMcG+yOdC9VWQMZZp+OlGo0xJX3DOE72RBCPaZq+yw9J
# Q8yNrmBx93Cy4x71t1L/l2+oXc11VZC/XkdcEVTNats2y+P0qJAkm0b/sOJYnZ3b
# fs3fnNLAUE90CV0k5VgDxZQ6die4ROpf8p2zN3lPXm36tSCiiz91LwF7Kaz59TyN
# LfumAMw9cQvP0Oe6KSXYODpAghExRbd3qS0xgg7eMIIO2gIBATCBgzBrMQswCQYD
# VQQGEwJVQTEWMBQGA1UECgwNUkVBTkUgTmV0d29yazEcMBoGA1UECwwTUkVBTkUg
# VHJ1c3QgTmV0d29yazEmMCQGA1UEAwwdUkVBTkUgRWNvc3lzdGVtIFRydXN0IFJv
# b3QgQ0ECFHQhKGJcs2nmxstAu8rFeiw1wC98MA0GCWCGSAFlAwQCAQUAoIIBATAZ
# BgkqhkiG9w0BCQMxDAYKKwYBBAGCNwIBBDAcBgorBgEEAYI3AgELMQ4wDAYKKwYB
# BAGCNwIBFTAvBgkqhkiG9w0BCQQxIgQgJEnD4WhjxpThIFbRjxP4UdFEmW1TlMw0
# Rcz3RwYolmswgZQGCisGAQQBgjcCAQwxgYUwgYKgPoA8AFIARQBBAE4ARQAgAE0A
# ZQBzAGgARAByAGkAdgBlACAATQBhAG4AYQBnAGUAcgAgAHYAMwAuADEALgAwoUCA
# Pmh0dHBzOi8vdHJ1c3QucmVhbmUuY29tLnVhL3JlbGVhc2VzLmh0bWw/YXBwPW1l
# c2hkcml2ZS1tYW5hZ2VyMA0GCSqGSIb3DQEBAQUABIIBAJuTNTpkkUpL0ERMkaLF
# XPiiA9EdnbqJWyEJgak7hsBXawmZvCEUFtZscGiwmd34c1Q0GqADwJruhUGVoSzw
# 4E5nJFLvwIYezI5XQE2UohRi87Bx+zRC8gMyyNjVt0BEdXIAIGkhBngKiIWnp/mG
# sizgYrVO7rjm7OxwTw1zfJLYszH2WNn6IysePIMp/20bqPa6b2AagXWeTBCiG3vv
# FTxUoKlscTG1fwVSoLYaUQUBk/Co6GXKVuLoeyJ/NRZyB2SAYtyj25E+VG2P+NNn
# JPzyPxL3Nd+QIXkP3CyCoOrvmpp/9UKVDgeihLUDrTtKZeE1MPF94RVNXQe4FMPU
# wiuhggwmMIIMIgYKKwYBBAGCNwMDATGCDBIwggwOBgkqhkiG9w0BBwKgggv/MIIL
# +wIBAzEPMA0GCWCGSAFlAwQCAQUAMHAGCyqGSIb3DQEJEAEEoGEEXzBdAgEBBgor
# BgEEAYPUXwEBMDEwDQYJYIZIAWUDBAIBBQAEIBTajSifzvm0sIBRmpiG8NyBwCTh
# MLUwSTd5AQPTl4UXAghKYpuqPOVh9xgPMjAyNjEyMzExMTI2NTZaoIIJ0jCCBCQw
# ggIMoAMCAQICFHrPrnNwjhVn24CmZhP8nlVaxvaQMA0GCSqGSIb3DQEBCwUAMGsx
# CzAJBgNVBAYTAlVBMRYwFAYDVQQKDA1SRUFORSBOZXR3b3JrMRwwGgYDVQQLDBNS
# RUFORSBUcnVzdCBOZXR3b3JrMSYwJAYDVQQDDB1SRUFORSBFY29zeXN0ZW0gVHJ1
# c3QgUm9vdCBDQTAeFw0yNjEyMDYxOTE0MThaFw0zMTEyMDUxOTE5MThaMH4xCzAJ
# BgNVBAYTAlVBMRwwGgYDVQQKDBNSRUFORSBUcnVzdCBOZXR3b3JrMSkwJwYDVQQL
# DCBSRkMgMzE2MSBUaW1lLVN0YW1waW5nIEF1dGhvcml0eTEmMCQGA1UEAwwdUkVB
# TkUgRWNvc3lzdGVtIFF1YWxpZmllZCBUU0EwWTATBgcqhkjOPQIBBggqhkjOPQMB
# BwNCAAQ2YNBm2CXIw6SOpT7bTeL1XNWRCqLQBsQ/xDz0UtMux5cA8ptubSWiGiqf
# e1vEM6viM81OQYsFPBmH528pOKV+o3gwdjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB
# /wQEAwIGwDAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDAdBgNVHQ4EFgQU/oKS+kIg
# trDXIASujmpBXdlplwMwHwYDVR0jBBgwFoAUEgAewy37m2q25xCoVTaWf4aFfoIw
# DQYJKoZIhvcNAQELBQADggIBAATA6xdold6bdjNOPtOHyUFpn0WmbB9yYCApHdiz
# 9sxf3Ef5A5X2ewwe0I3eokoKrD6ixvwJcZhYEZsgjU9BGbW0pRYr2nU9rel81F8d
# bAkd19JLvUHw4WBadbkKtWk0vVGfN9kZn1YfnqQtV7MtDeTiWZ1aTAs+LScznotY
# 8hjPr2b9++EcRp+mLfk+BqdIlo6UmYqCAF72pUiJhJEE9dSE19wPSoWvrmQDJ5jL
# MNVrzG7rR1k1r3yzauslnaaBzH/sNcLxHwk99nfxZvxqHWf9wMbbxN0R6hfw8gn9
# 6HSEUGfGN0yY4yuZCN4zu49vdo4i48r4mNX5jxnRtI7p5L/ogR0sBI6XmRaZJTHT
# 1KJVu8wHwNl+u72jAFGE565Exn4zmFKQn8MtJQDEH7vb0Hv+TDqGrwINk2PzaI2+
# akMDIsRGLWEygnhOHA0ZKJIXxvuHksGETEvhGZ1/eV6vsgo5Nskbvntem9AmMVdX
# jqMLcgyDLwKjxWmpkoviS+Xw5dnF7bCJF0jpvZB4xibhOu1P+RzIGj81g3TyKRGR
# MnGe7GyVCjpZh45Yv4ZrrxY7l5aWNCEnvdltl3eQ1ePWLP15ne9t9uQNaeh5wCgl
# ALZUuRTUQcwAluPx/LmlJpnD3NFhM8eIfJwyz3y7xchgheUNGQ+q/YFNedxoAEXe
# s4K5MIIFpjCCA46gAwIBAgIUVGfxUtMdjFcXIJRfLBbVr0d0R8QwDQYJKoZIhvcN
# AQELBQAwazELMAkGA1UEBhMCVUExFjAUBgNVBAoMDVJFQU5FIE5ldHdvcmsxHDAa
# BgNVBAsME1JFQU5FIFRydXN0IE5ldHdvcmsxJjAkBgNVBAMMHVJFQU5FIEVjb3N5
# c3RlbSBUcnVzdCBSb290IENBMB4XDTI2MTAxNzA4Mjk1NVoXDTM2MTAxNDA4MzQ1
# NVowazELMAkGA1UEBhMCVUExFjAUBgNVBAoMDVJFQU5FIE5ldHdvcmsxHDAaBgNV
# BAsME1JFQU5FIFRydXN0IE5ldHdvcmsxJjAkBgNVBAMMHVJFQU5FIEVjb3N5c3Rl
# bSBUcnVzdCBSb290IENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA
# z9uEDOsHbAY9qQ/KWjH9OF/BBzS9jVCDdAnGp7/IHbLsssJXNdoSIyauC0PIOq1L
# ioCkw5bka6Y0wNL8K89CoZ8qmE3+Nlfpcm652R1pwc69dx2X3mJ7qBAIQfZTFgaW
# kA3JzkC4uNvwVQdJ7Bgw7g27bwUQ2Xy6H6XvzfxfVm4i/ITLQLK+Lg1DQXNgmrt1
# Y7/VPHCKrbvjtzAuaKRL7eKjNTzGJJV3Q5vkq9Z1uZ3y/IvXLdv9CF6ClhguXlXd
# cUh8magKIM76g3ZiBcfi+bSZKxV0eSb6vg5/7XtqoGLOdifRLtO6OcjufXOmSkmL
# DcLm15H3+qD+FqIXtWL7kOXwTGnhNL6ru3VErI6kXhkXzzu5KQIncHuDq57LnewS
# LPz5U3Oe4Xk8B7372PF0f0Q8e4vVsW5pLx/Fmoieh3+aB2VRHoiixv1BMpiAymvy
# dgYIFLDgAxLzoVfDTlYjHhXLoC/wXCqPXpAW9TQHUseQs5e8BBTi+5gTQ1o0pFM1
# u7mbQV1vHk1DCaijV4HL9zaJs+oORzalVbPDaHJ5lAm1nUoJkkBDLkr+Xaf3qQ4r
# 6YGmI8cM+9AunJXAVLlj28gMMBAsXAYdyRaI3NULrQR58UtBDyGv3u59OtBl0OLB
# nmqP0JJC6Eg2kwRGITAr8fZ59yPDqNyy0tykWhLHpG8CAwEAAaNCMEAwDwYDVR0T
# AQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAYYwHQYDVR0OBBYEFBIAHsMt+5tqtucQ
# qFU2ln+GhX6CMA0GCSqGSIb3DQEBCwUAA4ICAQAYe+Ma7CiPzafm829O2ivdmRin
# ko0FypHk3SaOBLM5a4069KhVui+8iu7VgTvniXI9chXJIPoHImoQWDgSkRr9J1j3
# LnMDDsKPzFEnfWqHtg5Fe+SypEX1QpOjb5akClvRDpBIp7AYcdzUSbQXLqyX129V
# 58CU9Skl0f5Dp+SLC5GIjON2oCuybUOON3RxGnPWA3nYOUhkQGqdJ4z4ph8LyFzh
# JFz0Z3B1GrUI5SzSUW45eBiGLzzu71e0I2zt/ioPlxkv4+KaMfN2ulN3Ev5hL09A
# nC0ywmC1STcDbt3q0ZUgVxlkYx59E8GrrUO90wiD+x3XuVeOmNVz8NuQNHTaPko0
# cvO4lKlTaIdHWhaQbdnUsODXm7TIBiVAAGLcizhZY4+t3sA87VTW+Xflr5PqfmO8
# tU2S3yAObxyCHGwWlvJlFQ03BhRAeIEZs+7J7EJQTeUHgcJCEQVTdX/fryFDWYiM
# Mkd0xwb7I50L1VZAxlmn46UajTElfcM4TvZEEI9pmr7LD0lDzI2uYHH3cLLjHvW3
# Uv+Xb6hdzXVVkL9eR1wRVM1q2zbL4/SokCSbRv+w4lidndt+zd+c0sBQT3QJXSTl
# WAPFlDp2J7hE6l/ynbM3eU9ebfq1IKKLP3UvAXsprPn1PI0t+6YAzD1xC8/Q57op
# Jdg4OkCCETFFt3epLTGCAZswggGXAgEBMIGDMGsxCzAJBgNVBAYTAlVBMRYwFAYD
# VQQKDA1SRUFORSBOZXR3b3JrMRwwGgYDVQQLDBNSRUFORSBUcnVzdCBOZXR3b3Jr
# MSYwJAYDVQQDDB1SRUFORSBFY29zeXN0ZW0gVHJ1c3QgUm9vdCBDQQIUes+uc3CO
# FWfbgKZmE/yeVVrG9pAwDQYJYIZIAWUDBAIBBQCggaYwGgYJKoZIhvcNAQkDMQ0G
# CyqGSIb3DQEJEAEEMB4GCSqGSIb3DQEJBTERGA8yMDI2MTIzMTExMjY1NlowLwYJ
# KoZIhvcNAQkEMSIEIE813jNbf15aKUZS1rp313LU/+v0TO5P23YF3qPPuhBYMDcG
# CyqGSIb3DQEJEAIvMSgwJjAkMCIEIJ6OrCPETrnqA5zoXqfn73x/6p01nIkIHQI2
# 9xem7O1nMAoGCCqGSM49BAMCBEgwRgIhAPqQ2LU8l7ICJ67YUnSbA6xNQYj55Kgb
# o7RWfNZzAdPRAiEAjBDVSZ8XGzl7fIdI8ltS7SeZwR4PpwTLaRPIgqvcb+4=
# SIG # End signature block
