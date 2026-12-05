<#
.SYNOPSIS
  Fetch lab boot assets listed in assets.lock.json into an untrusted directory.

.DESCRIPTION
  Default is a dry run: it lists what would be fetched and fetches nothing.
  -Execute is required to touch the network.
  Only https URLs on the manifest's allowedHosts (each redirect hop is checked too) are followed.
  A file whose manifest entry has no pinned SHA-256 is refused, unless -TrustOnFirstUse is given;
  then it is downloaded, hashed, and the hash is printed for the owner to pin by hand.
  Nothing downloaded is ever executed, extracted, unblocked or opened.
  Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [switch]$Execute,
    [switch]$TrustOnFirstUse,
    [string]$Manifest = '',
    [string]$Dest = '',
    [string[]]$Only = @()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Manifest) { $Manifest = Join-Path $RepoRoot 'assets.lock.json' }
if (-not $Dest) { $Dest = Join-Path $RepoRoot 'assets' }
$MaxBytes = 64MB
$MaxHops = 5

# Fixed ceiling on hosts: the manifest may narrow this list but never widen it.
$HostCeiling = @('boot.ipxe.org', 'github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com')

function Test-AllowedUrl([string]$Url, [string[]]$Hosts) {
    $u = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return "not an absolute URL: $Url" }
    if ($u.Scheme -ne 'https') { return "refused non-https URL: $Url" }
    if ($u.UserInfo) { return "refused URL with credentials: $Url" }
    if ($Hosts -notcontains $u.Host.ToLowerInvariant()) { return "host not allowed: $($u.Host)" }
    return $null
}

if (-not (Test-Path -LiteralPath $Manifest)) { throw "manifest not found: $Manifest" }
$doc = Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
$hosts = @($doc.allowedHosts | ForEach-Object { $_.ToLowerInvariant() } | Where-Object { $HostCeiling -contains $_ })
if ($hosts.Count -eq 0) { throw 'manifest allowedHosts is empty or outside the fixed list' }

# Validate the whole manifest before any network use.
$entries = @()
foreach ($a in $doc.assets) {
    if ($a.name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { throw "unsafe asset name: $($a.name)" }
    $why = Test-AllowedUrl $a.url $hosts
    if ($why) { throw "asset $($a.name): $why" }
    $sha = ''
    if ($a.sha256) { $sha = ([string]$a.sha256).ToLowerInvariant() }
    if ($sha -and $sha -notmatch '^[0-9a-f]{64}$') { throw "asset $($a.name): sha256 is not 64 hex digits" }
    if ($a.pinned -and -not $sha) { throw "asset $($a.name): pinned is true but sha256 is empty" }
    if ($sha -and -not $a.pinned) { throw "asset $($a.name): sha256 present but pinned is false" }
    if ($Only.Count -gt 0 -and $Only -notcontains $a.name) { continue }
    $entries += [pscustomobject]@{ Name = $a.name; Url = $a.url; Sha = $sha; Pinned = [bool]$a.pinned }
}

function Get-Download([string]$Url, [string]$OutFile, [string[]]$Hosts) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $current = $Url
    for ($hop = 0; $hop -le $MaxHops; $hop++) {
        $why = Test-AllowedUrl $current $Hosts
        if ($why) { throw "redirect chain: $why" }
        $req = [Net.HttpWebRequest]::Create($current)
        $req.AllowAutoRedirect = $false
        $req.UserAgent = 'pxekit-fetch-assets'
        $req.Timeout = 60000
        $resp = $req.GetResponse()
        try {
            $code = [int]$resp.StatusCode
            if ($code -ge 300 -and $code -lt 400) {
                $loc = $resp.Headers['Location']
                if (-not $loc) { throw "redirect without Location from $current" }
                $current = ([Uri]::new([Uri]$current, $loc)).AbsoluteUri
                continue
            }
            if ($code -ne 200) { throw "HTTP $code from $current" }
            if ($resp.ContentLength -gt $MaxBytes) { throw "refused: $($resp.ContentLength) bytes exceeds $MaxBytes" }
            $in = $resp.GetResponseStream()
            $out = [IO.File]::Create($OutFile)
            try {
                $buf = New-Object byte[] 65536
                $total = 0L
                while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
                    $total += $n
                    if ($total -gt $MaxBytes) { throw "refused: download exceeds $MaxBytes bytes" }
                    $out.Write($buf, 0, $n)
                }
            } finally { $out.Dispose(); $in.Dispose() }
            return
        } finally { $resp.Close() }
    }
    throw "too many redirects from $Url"
}

Write-Host "manifest: $Manifest"
Write-Host "dest:     $Dest (untrusted; keep out of git)"
if (-not $Execute) { Write-Host 'DRY RUN: nothing will be fetched. Pass -Execute to download.' }

$failed = 0
foreach ($e in $entries) {
    $state = if ($e.Pinned) { "pinned $($e.Sha)" } else { 'NOT PINNED' }
    if (-not $Execute) {
        $note = ''
        if (-not $e.Pinned -and -not $TrustOnFirstUse) { $note = '  (would be refused without -TrustOnFirstUse)' }
        Write-Host ("{0,-18} {1}`n{2,-18} {3}{4}" -f $e.Name, $e.Url, '', $state, $note)
        continue
    }
    if (-not $e.Pinned -and -not $TrustOnFirstUse) {
        Write-Host "REFUSED  $($e.Name): no pinned hash (use -TrustOnFirstUse, then pin the printed hash)"
        $failed++
        continue
    }
    New-Item -ItemType Directory -Force -Path $Dest | Out-Null
    $final = Join-Path $Dest $e.Name
    $part = "$final.part"
    try {
        Get-Download $e.Url $part $hosts
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $part).Hash.ToLowerInvariant()
        if ($e.Pinned) {
            if ($got -ne $e.Sha) {
                Remove-Item -LiteralPath $part -Force
                throw "hash mismatch: expected $($e.Sha), got $got; file discarded"
            }
            Move-Item -LiteralPath $part -Destination $final -Force
            Write-Host "OK       $($e.Name) sha256 $got"
        } else {
            Move-Item -LiteralPath $part -Destination $final -Force
            Write-Host "UNPINNED $($e.Name) sha256 $got"
            Write-Host "         verify by an independent route (docs/assets.md), then set sha256 and pinned=true in the manifest"
        }
    } catch {
        if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }
        Write-Host "FAILED   $($e.Name): $($_.Exception.Message)"
        $failed++
    }
}
if ($failed -gt 0) { exit 1 }
