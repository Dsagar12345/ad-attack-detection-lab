# Starts the lab. start-lab.cmd runs this, so you don't have to change any PowerShell settings.
# The first time, it asks you to accept the trial terms, makes up the passwords and waits
# until Windows has installed itself. After that, it only starts everything again.

param([switch]$AcceptTerms)

Set-Location $PSScriptRoot

docker version --format '{{.Server.Version}}' | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Output 'Docker is not running. Open Docker Desktop, wait until it says "Engine running", and try again.'
    exit 1
}

if (-not (Test-Path .env)) {
    if (-not $AcceptTerms) {
        Write-Output 'This lab uses trial versions of two programs, which you may only use if you accept their terms:'
        Write-Output '  Windows Server 2025 (180 days)  https://www.microsoft.com/evalcenter/evaluate-windows-server-2025'
        Write-Output '  Splunk (60 days)                https://www.splunk.com/en_us/legal/splunk-general-terms.html'
        if ((Read-Host 'Type yes if you accept both') -ne 'yes') { exit 1 }
    }
    $letters = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $passwords = 1..2 | ForEach-Object {
        $bytes = New-Object byte[] 16
        $random.GetBytes($bytes)
        'Lab-7' + -join ($bytes | ForEach-Object { $letters[$_ % $letters.Count] })
    }
    @(
        "WINDOWS_PASSWORD=$($passwords[0])"
        "SPLUNK_PASSWORD=$($passwords[1])"
        'SPLUNK_TERMS=--accept-sgt-current-at-splunk-com'
    ) | Set-Content -Path .env -Encoding ascii
}

# Windows Server needs the processor's virtualization. Docker Desktop has the driver for it,
# but doesn't load it by itself.
if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    wsl.exe -d docker-desktop -- sh -c 'modprobe kvm_amd 2>/dev/null || modprobe kvm_intel 2>/dev/null; modprobe tun 2>/dev/null; test -e /dev/kvm'
    if ($LASTEXITCODE -ne 0) {
        Write-Output 'Docker cannot use virtualization on this computer, so Windows Server cannot run in it. See "If something goes wrong" in README.md.'
        exit 1
    }
}

# Kali's image only has to be built once. Splunk's has the rules in it, so it is built every
# time, in case you changed one. Without the setting, Docker would take every build for a
# change and restart Splunk each time.
$env:BUILDX_NO_DEFAULT_ATTESTATIONS = '1'
$images = if (docker image ls --quiet ad-lab-kali) { 'splunk' } else { 'splunk', 'kali' }
docker compose build $images
if ($LASTEXITCODE -ne 0) { exit 1 }

docker compose up --detach
if ($LASTEXITCODE -ne 0) { exit 1 }

docker compose exec office lab-status
if ($LASTEXITCODE -ne 0) { exit 1 }

$settings = Get-Content .env -Raw | ConvertFrom-StringData
Write-Output ''
Write-Output "Splunk:   http://localhost:8000   user admin           password $($settings.SPLUNK_PASSWORD)"
Write-Output "Windows:  http://localhost:8006   user Administrator   password $($settings.WINDOWS_PASSWORD)"
Write-Output ''
Write-Output 'Next: docker compose exec kali attack 1'
