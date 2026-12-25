# Step 2 of 2. Runs once after the restart. It adds the people, plants the weak spots that
# the attacks use, turns on the right logs and sends them to Splunk.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Start-Transcript -Path C:\OEM\setup.log -Append

# After its first start, the directory needs a few minutes before it answers.
do {
    Start-Sleep -Seconds 10
    try { $root = (Get-ADDomain).DistinguishedName } catch { $root = $null }
} until ($root)

# The drive AD: is only there if the directory already answered when its commands were loaded.
if (-not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name AD -PSProvider ActiveDirectory -Root '' -Server localhost | Out-Null
}


# --- The company ---

Write-Output 'Step 2 of 2: adding the people and the service accounts.'
New-ADOrganizationalUnit -Name People -Path $root
New-ADOrganizationalUnit -Name 'Service accounts' -Path $root

foreach ($person in Import-Csv C:\OEM\people.csv) {
    if (-not (Get-ADGroup -Filter "Name -eq '$($person.department)'")) {
        New-ADGroup -Name $person.department -GroupScope Global -Path "OU=People,$root"
    }
    New-ADUser -Name $person.name -SamAccountName $person.login -UserPrincipalName "$($person.login)@corp.internal" `
        -Department $person.department -Path "OU=People,$root" -PasswordNeverExpires $true -Enabled $true `
        -AccountPassword (ConvertTo-SecureString -String $person.password -AsPlainText -Force)
    Add-ADGroupMember -Identity $person.department -Members $person.login
}

foreach ($service in Import-Csv C:\OEM\services.csv) {
    New-ADUser -Name $service.login -SamAccountName $service.login -UserPrincipalName "$($service.login)@corp.internal" `
        -Description $service.description -ServicePrincipalNames $service.spn `
        -Path "OU=Service accounts,$root" -PasswordNeverExpires $true -Enabled $true `
        -AccountPassword (ConvertTo-SecureString -String $service.password -AsPlainText -Force)
}


# --- The weak spots. Three more are the easy passwords in the two CSV files. ---

# An old account that gets a ticket without proving that it knows its password.
Set-ADAccountControl -Identity old.scanner -DoesNotRequirePreAuth $true

# An old website that still asks for RC4, which Microsoft advises against.
Set-ADUser -Identity svc_web -Replace @{ 'msDS-SupportedEncryptionTypes' = 0x24 }

# A backup account that may copy the whole password database, which no backup needs.
foreach ($right in 'Replicating Directory Changes', 'Replicating Directory Changes All') {
    dsacls.exe $root /G "CORP\svc_backup:CA;$right" | Out-Null
}


# --- The logs ---

Write-Output 'Turning on the logs.'
# Keep the choices below, even if an old-style policy says something else.
Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
foreach ($subcategory in 'Logon', 'Credential Validation', 'Kerberos Authentication Service', 'Kerberos Service Ticket Operations',
    'Directory Service Access', 'User Account Management', 'Security Group Management') {
    auditpol.exe /set /subcategory:"$subcategory" /success:enable /failure:enable | Out-Null
}
wevtutil.exe set-log Security /maxsize:268435456

# Copying the password database is only logged for accounts that the directory is told to
# watch. By default those are people and administrators, not computers. Watch everyone.
$everyone = New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
$acl = Get-Acl -Path "AD:\$root" -Audit
foreach ($right in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c') {
    $acl.AddAuditRule((New-Object System.DirectoryServices.ActiveDirectoryAuditRule $everyone, 'ExtendedRight', 'Success', ([guid]$right)))
}
Set-Acl -Path "AD:\$root" -AclObject $acl


# --- The forwarder, which sends the logs to Splunk ---

Write-Output 'Installing the Splunk forwarder.'
$version = '10.9.0.3'
$installer = 'C:\OEM\splunkforwarder.msi'
Invoke-WebRequest -UseBasicParsing -OutFile $installer -Uri "https://download.splunk.com/products/universalforwarder/releases/$version/windows/splunkforwarder-$version-ea9017c935fa-windows-x64.msi"

$signature = Get-AuthenticodeSignature -FilePath $installer
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Splunk') { throw 'The forwarder is not signed by Splunk.' }

$install = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i $installer AGREETOLICENSE=Yes USE_LOCAL_SYSTEM=1 LAUNCHSPLUNK=0 SPLUNKUSERNAME=admin GENRANDOMPASSWORD=1 /quiet /norestart /l*v C:\OEM\forwarder.log"
if ($install.ExitCode -ne 0) { throw "The forwarder's installer failed with code $($install.ExitCode). See C:\OEM\forwarder.log." }

$settings = 'C:\Program Files\SplunkUniversalForwarder\etc\apps\lab\local'
New-Item -ItemType Directory -Path $settings -Force | Out-Null
Copy-Item -Path C:\OEM\forwarder\*.conf -Destination $settings

# Start with an empty log, because building a domain looks a lot like attacking one.
wevtutil.exe clear-log Security
Start-Service -Name SplunkForwarder


# --- Done ---

# Nobody needs to be signed in at the domain controller all the time.
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name AutoAdminLogon -Value 0
Remove-Item -Path $installer
Unregister-ScheduledTask -TaskName 'Lab setup' -Confirm:$false
Write-Output 'The lab is ready.'
Stop-Transcript
