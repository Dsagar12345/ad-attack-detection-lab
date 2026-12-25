# Step 1 of 2. Makes this new Windows Server the domain controller of corp.internal.
# Windows restarts at the end, and step 2 then starts by itself.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Start-Transcript -Path C:\OEM\setup.log -Append
Write-Output 'Step 1 of 2: making this server a domain controller. Windows restarts by itself when it is done.'

# Sign-ins with Kerberos fail if the clocks are more than five minutes apart, so take the
# time from the container that this Windows runs in.
Set-TimeZone -Id UTC
[TimeZoneInfo]::ClearCachedData()
$clock = (Invoke-WebRequest -UseBasicParsing -Method Head -Uri http://host.lan:8006).Headers.Date
Set-Date -Date ([datetime]::Parse($clock)) | Out-Null

# Since the updates of 2026, a domain controller encrypts service tickets with AES unless an
# account asks for the old RC4. The trial version is older than that, so turn the new way on.
$kerberos = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
New-Item -Path $kerberos -Force | Out-Null
Set-ItemProperty -Path $kerberos -Name RC4DefaultDisablementPhase -Value 2 -Type DWord

# Step 2 has to run after the restart, before anyone signs in.
$step2 = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\OEM\2-set-up-domain.ps1'
Register-ScheduledTask -TaskName 'Lab setup' -Action $step2 -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null

Write-Output 'Installing Active Directory. This takes a few minutes.'
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null

# This password is only for repairing a broken domain. The lab can be made again instead,
# so it is random and not written down.
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$recovery = ConvertTo-SecureString -String ('Aa1-' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force

Write-Output 'Creating the domain corp.internal. This takes a few minutes too.'
Install-ADDSForest -DomainName corp.internal -DomainNetbiosName CORP -InstallDns -SafeModeAdministratorPassword $recovery -Force
