<#
.SYNOPSIS
  Capture one Hyper-V network-boot exchange with pktmon and prepare it for conversion to a pxekit fixture.

.DESCRIPTION
  DRY RUN BY DEFAULT: prints every step and runs nothing. With -Execute it
    1. checks the output folder is outside the repository and empty or new,
    2. (with -ResetPktmonFilters only) removes ALL existing pktmon filters,
    3. adds pktmon filters for the lab subnet and DHCP ports,
    4. starts a pktmon capture (whole packets, NIC components),
    5. waits while YOU start the VM, then stops the capture,
    6. converts the .etl to pcapng,
    7. writes hashes and run notes, and prints the pcap2fixture command.
  It changes NOTHING in the Hyper-V configuration (no switch, VM, adapter, firmware or boot order) and
  never starts or stops a VM. It changes pktmon state on this host and writes files under -OutDir.
  See scripts/capture-hyperv.md for what is verified and what is not. This script was parse-checked
  only; its first run is the first test of it.

.PARAMETER Scenario   Gen1Legacy, Gen2Pxe or Gen2Http. Selects labels printed in the notes.
.PARAMETER VmName     The VM that will boot; used only to read its generation, with -Execute.
.PARAMETER ClientMac  The guest adapter MAC, as 00-15-5D-AA-00-02. Used by pcap2fixture to decide direction.
.PARAMETER GuestFirmware  Free text recorded in the fixture: what you know about the guest firmware.
.PARAMETER OutDir     Per-run folder OUTSIDE the repository.
.PARAMETER LabSubnet  Lab subnet in CIDR form (default 192.168.77.0/24).
.PARAMETER CaptureSeconds  How long to capture after the prompt (default 180).
.PARAMETER Execute    Actually run. Without it nothing is run.
.PARAMETER ResetPktmonFilters  Run 'pktmon filter remove' first (removes every filter, yours included).
.PARAMETER Pcap2Fixture  Optional path to a built pcap2fixture executable; if given the fixture is also written.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Gen1Legacy', 'Gen2Pxe', 'Gen2Http')][string]$Scenario,
    [Parameter(Mandatory)][string]$VmName,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}$')][string]$ClientMac,
    [Parameter(Mandatory)][string]$GuestFirmware,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$LabSubnet = '192.168.77.0/24',
    [ValidateRange(10, 1800)][int]$CaptureSeconds = 180,
    [switch]$Execute,
    [switch]$ResetPktmonFilters,
    [string]$Pcap2Fixture
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path.TrimEnd('\')
$date = Get-Date -Format 'yyyy-MM-dd'
$expect = @{
    Gen1Legacy = @{ Generation = 1; Nic = 'legacy';    Name = 'gen1-legacy-pxe' }
    Gen2Pxe    = @{ Generation = 2; Nic = 'synthetic'; Name = 'gen2-pxe' }
    Gen2Http   = @{ Generation = 2; Nic = 'synthetic'; Name = 'gen2-http' }
}[$Scenario]

$full = [System.IO.Path]::GetFullPath($OutDir).TrimEnd('\')
if ($full -eq $repoRoot -or $full.StartsWith($repoRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "OutDir '$full' is inside the repository '$repoRoot'. Captures never go in the repository."
}

$etl = Join-Path $full "$($expect.Name).etl"
$pcapng = Join-Path $full "$($expect.Name).pcapng"
$fixtureOut = Join-Path $full "$($expect.Name).fixture"

$steps = @()
if ($ResetPktmonFilters) { $steps += , @('pktmon', 'filter', 'remove') }
$steps += , @('pktmon', 'filter', 'add', '-i', $LabSubnet)
foreach ($p in 67, 68, 4011) { $steps += , @('pktmon', 'filter', 'add', '-p', "$p") }
$steps += , @('pktmon', 'start', '--capture', '--comp', 'nics', '--pkt-size', '0', '--file-name', $etl)
# (wait for you to boot the VM)
$steps += , @('pktmon', 'stop')
$steps += , @('pktmon', 'etl2pcap', $etl, '--out', $pcapng)

function Format-Step([string[]]$s) { ($s | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ' }

$fixtureArgs = @(
    '--in', $pcapng, '--out', $fixtureOut, '--client-mac', $ClientMac, '--name', "hyperv-$($expect.Name)",
    '--provenance', 'real', '--capture-date', $date, '--host-os-build', '<HOST_OS_BUILD>',
    '--guest-generation', "$($expect.Generation)", '--guest-firmware', $GuestFirmware,
    '--nic-type', $expect.Nic, '--source', "pktmon $date, capture sha256 <PCAPNG_SHA256>, scenario $Scenario"
)

Write-Host "Scenario     : $Scenario (guest generation $($expect.Generation), nic $($expect.Nic))"
Write-Host "Output folder: $full"
Write-Host "Hyper-V config changed by this script: none"
Write-Host ''
Write-Host 'Steps:'
$i = 1
foreach ($s in $steps) {
    Write-Host ("  {0}. {1}" -f $i, (Format-Step $s))
    if ($s[1] -eq 'start') { Write-Host "     -> then YOU start VM '$VmName'; capture runs up to $CaptureSeconds s (Enter ends it early)"; }
    $i++
}
Write-Host '  then: pcap2fixture (see below)'
Write-Host ''

if (-not $Execute) {
    Write-Host 'DRY RUN: nothing was run. Add -Execute to run the steps above.'
    Write-Host ('pcap2fixture arguments: ' + (Format-Step $fixtureArgs))
    return
}

# ---- everything below runs only with -Execute ----

if (-not (Get-Command pktmon.exe -ErrorAction SilentlyContinue)) { throw 'pktmon.exe not found (needs Windows 10 1809+ or Server 2019+).' }
if ((Test-Path $full) -and (Get-ChildItem -Force $full | Select-Object -First 1)) { throw "OutDir '$full' is not empty; use a new folder per run." }

# Read-only check that the VM matches the scenario. Needs Hyper-V Administrators; if the cmdlet is
# missing or denied this stops the run before anything changes.
$vm = Get-VM -Name $VmName
if ($vm.Generation -ne $expect.Generation) { throw "VM '$VmName' is generation $($vm.Generation); scenario $Scenario needs $($expect.Generation)." }
if ($vm.State -ne 'Off') { throw "VM '$VmName' is $($vm.State); start with the VM Off so the capture sees the whole boot." }

New-Item -ItemType Directory -Force -Path $full | Out-Null
$os = Get-CimInstance Win32_OperatingSystem
$hostBuild = "$($os.Caption) $($os.Version) build $($os.BuildNumber)"

function Invoke-Step([string[]]$s) {
    Write-Host ("> " + (Format-Step $s))
    & $s[0] $s[1..($s.Count - 1)]
    if ($LASTEXITCODE -ne 0) { throw "Command failed with exit code ${LASTEXITCODE}: $(Format-Step $s)" }
}

$started = $false
try {
    foreach ($s in $steps) {
        if ($s[1] -eq 'stop') { break }
        Invoke-Step $s
        if ($s[1] -eq 'start') { $started = $true }
    }
    Write-Host ''
    Write-Host "Capture is running. Start VM '$VmName' now."
    Write-Host "Waiting up to $CaptureSeconds s; press Enter to end earlier."
    $deadline = (Get-Date).AddSeconds($CaptureSeconds)
    while ((Get-Date) -lt $deadline) {
        if ([Console]::KeyAvailable) { [void][Console]::ReadKey($true); break }
        Start-Sleep -Milliseconds 250
    }
}
finally {
    if ($started) {
        Write-Host '> pktmon stop'
        & pktmon stop
    }
}

foreach ($s in $steps) { if ($s[1] -eq 'etl2pcap') { Invoke-Step $s } }

$etlHash = (Get-FileHash -Algorithm SHA256 $etl).Hash.ToLowerInvariant()
$pcapHash = (Get-FileHash -Algorithm SHA256 $pcapng).Hash.ToLowerInvariant()
$fixtureArgs = $fixtureArgs | ForEach-Object { $_.Replace('<HOST_OS_BUILD>', $hostBuild).Replace('<PCAPNG_SHA256>', $pcapHash) }

$notes = @(
    "scenario: $Scenario", "date: $date", "host: $hostBuild", "vm: $VmName (generation $($vm.Generation))",
    "client-mac: $ClientMac", "guest-firmware: $GuestFirmware", "lab-subnet: $LabSubnet",
    "etl sha256: $etlHash", "pcapng sha256: $pcapHash",
    'steps:') + ($steps | ForEach-Object { '  ' + (Format-Step $_) })
$notes | Set-Content -Encoding UTF8 (Join-Path $full 'run-notes.txt')

Write-Host ''
Write-Host "etl    : $etl  ($etlHash)"
Write-Host "pcapng : $pcapng  ($pcapHash)"
Write-Host 'Next: read docs/fixtures.md, then convert (if the fixture holds each packet twice, redo etl2pcap with --component-id).'
Write-Host ('pcap2fixture arguments: ' + (Format-Step $fixtureArgs))

if ($Pcap2Fixture) {
    & $Pcap2Fixture @fixtureArgs
    if ($LASTEXITCODE -ne 0) { throw 'pcap2fixture failed' }
    Write-Host "Fixture written to $fixtureOut. Copy it to fixtures/hyperv/ and never edit it."
}
