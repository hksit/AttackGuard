# AttackGuard: collects Windows security settings as JSON (read-only, changes nothing).
# Run elevated. Used by "attackguard harden"; can also be run by hand:
#   powershell -NoProfile -ExecutionPolicy Bypass -File windows_collect.ps1 > facts.json
$ErrorActionPreference = 'SilentlyContinue'
$f = [ordered]@{}

# Set ATTACKGUARD_TRACE=1 to print the time each section starts (to stderr) when a collection is slow.
function Step($name) { if ($env:ATTACKGUARD_TRACE) { [Console]::Error.WriteLine("$(Get-Date -Format HH:mm:ss) $name") } }

function RegVal($path, $name) {
  try { $v = (Get-ItemProperty -Path ("Registry::" + $path) -Name $name -ErrorAction Stop).$name; return $v } catch { return $null }
}

# ---------- OS
Step 'OS'
$cv = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$f.os = [ordered]@{
  caption = $os.Caption; build = [int]$os.BuildNumber; ubr = RegVal $cv 'UBR'
  edition = RegVal $cv 'EditionID'; display_version = RegVal $cv 'DisplayVersion'
  product_type = [int]$os.ProductType; domain_joined = [bool]$cs.PartOfDomain; hostname = $env:COMPUTERNAME
  installation_type = RegVal $cv 'InstallationType'
}

# ---------- Updates
Step 'Updates'
$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
$f.last_hotfix = if ($hf) { $hf.InstalledOn.ToString('yyyy-MM-dd') } else { $null }
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $s.GetTotalHistoryCount()
  $h = $s.QueryHistory(0, [Math]::Min($n, 200)) | Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 }
  $sec = $h | Where-Object { $_.Title -match 'Cumulative Update|Security' } | Sort-Object Date -Descending | Select-Object -First 1
  $f.last_security_update = if ($sec) { $sec.Date.ToString('yyyy-MM-dd') } else { $null }
} catch { $f.last_security_update = $null }
$f.wuauserv_start = (Get-Service wuauserv).StartType.ToString()
$f.wu_no_auto_update = RegVal 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'

# ---------- Installed applications
Step 'Installed applications'
$apps = @()
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
  Get-ItemProperty $k | Where-Object { $_.DisplayName -and -not $_.SystemComponent } | ForEach-Object {
    $apps += [ordered]@{ name = $_.DisplayName; version = $_.DisplayVersion; installed = $_.InstallDate; publisher = $_.Publisher }
  }
}
$f.apps = $apps
$c2r = 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
$f.office_c2r = [ordered]@{ products = RegVal $c2r 'ProductReleaseIds'; version = RegVal $c2r 'VersionToReport'
  updates_enabled = RegVal $c2r 'UpdatesEnabled'; channel = RegVal $c2r 'CDNBaseUrl' }

# ---------- Office macro / OLE policies (machine and every loaded user hive)
Step 'Office macro / OLE policies (machine and every loaded user hive)'
$officeApps = 'word', 'excel', 'powerpoint', 'access', 'visio', 'publisher', 'outlook', 'project'
$hives = @('HKLM')
Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { $hives += "HKU\$($_.PSChildName)" }
$mac = @()
foreach ($hv in $hives) {
  $root = $hv.Replace('HKU', 'HKEY_USERS') + '\Software\Policies\Microsoft\Office\16.0'
  foreach ($a in $officeApps) {
    $p = "$root\$a\security"
    $mac += [ordered]@{ hive = $hv; app = $a; vbawarnings = RegVal $p 'VBAWarnings'
      block_internet = RegVal $p 'BlockContentExecutionFromInternet'; packager_prompt = RegVal $p 'PackagerPrompt'
      require_signed_v3 = RegVal $p 'VBAWarnings' ; disable_unsigned_enable = RegVal $p 'DisableTrustBarNotificationsFromUnsignedMacros' }
  }
  $mac += [ordered]@{ hive = $hv; app = 'common'; macro_scan = RegVal "$root\common\security" 'MacroRuntimeScanScope' }
}
$f.office_policies = $mac

# ---------- Defender / ASR
Step 'Defender / ASR'
$mp = Get-MpComputerStatus
$pref = Get-MpPreference
$f.defender = [ordered]@{
  installed = [bool]$mp; realtime = $mp.RealTimeProtectionEnabled; am_service = $mp.AMServiceEnabled
  tamper = $mp.IsTamperProtected; sig_updated = if ($mp) { $mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { $null }
  pua = $pref.PUAProtection; network_protection = $pref.EnableNetworkProtection; cloud = $pref.MAPSReporting
  asr_ids = @($pref.AttackSurfaceReductionRules_Ids); asr_actions = @($pref.AttackSurfaceReductionRules_Actions)
}
$f.third_party_av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { $_.displayName })

# ---------- Application control
Step 'Application control'
$alp = Get-AppLockerPolicy -Effective -Xml
$al = @()
if ($alp) {
  $x = [xml]$alp
  foreach ($rc in $x.AppLockerPolicy.RuleCollection) {
    $cnt = ($rc.ChildNodes | Measure-Object).Count
    $al += [ordered]@{ type = $rc.Type; mode = $rc.EnforcementMode; rules = $cnt }
  }
}
$f.applocker = $al
$f.appidsvc = (Get-Service AppIDSvc).Status.ToString()
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$f.deviceguard = [ordered]@{
  vbs_status = $dg.VirtualizationBasedSecurityStatus; services_running = @($dg.SecurityServicesRunning)
  ci_kernel = $dg.CodeIntegrityPolicyEnforcementStatus; ci_user = $dg.UsermodeCodeIntegrityPolicyEnforcementStatus
}
$f.wdac_policies = @(Get-ChildItem "$env:windir\System32\CodeIntegrity\CiPolicies\Active\*.cip" | ForEach-Object { $_.Name })
$f.smart_app_control = RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
$f.vuln_driver_blocklist = RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'

# ---------- Credentials / admin
Step 'Credentials / admin'
$lsa = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
$f.lsa = [ordered]@{ run_as_ppl = RegVal $lsa 'RunAsPPL'; lm_compat = RegVal $lsa 'LmCompatibilityLevel'
  no_lm_hash = RegVal $lsa 'NoLMHash'; restrict_anonymous = RegVal $lsa 'RestrictAnonymous'
  restrict_anonymous_sam = RegVal $lsa 'RestrictAnonymousSAM'; everyone_anon = RegVal $lsa 'EveryoneIncludesAnonymous' }
$f.wdigest = RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
$f.cached_logons = RegVal 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
$cd = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
$f.remote_cred_guard = [ordered]@{ restricted_admin = RegVal $cd 'RestrictedRemoteAdministration'; allow_protected = RegVal $cd 'AllowProtectedCreds' }
$f.hvci = RegVal 'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
$sys = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$f.uac = [ordered]@{ enable_lua = RegVal $sys 'EnableLUA'; admin_prompt = RegVal $sys 'ConsentPromptBehaviorAdmin'
  local_account_token_filter = RegVal $sys 'LocalAccountTokenFilterPolicy'; inactivity_timeout = RegVal $sys 'InactivityTimeoutSecs' }
$admins = @()
try { Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $admins += [ordered]@{ name = $_.Name; class = $_.ObjectClass; source = $_.PrincipalSource.ToString() } } } catch {}
$f.local_admins = $admins
$users = @()
Get-LocalUser | ForEach-Object {
  $users += [ordered]@{ name = $_.Name; sid = $_.SID.Value; enabled = $_.Enabled
    last_logon = if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd') } else { $null }
    password_required = $_.PasswordRequired }
}
$f.local_users = $users
$f.laps = [ordered]@{
  windows_laps = RegVal 'HKLM\SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'
  windows_laps_gpo = RegVal 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' 'BackupDirectory'
  legacy = RegVal 'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled' }
$f.whfb = RegVal 'HKLM\SOFTWARE\Policies\Microsoft\PassportForWork' 'Enabled'

# ---------- Features
Step 'Features'
$feat = [ordered]@{}
# One fast CIM query instead of Get-WindowsOptionalFeature (DISM), which can take minutes per feature on servers.
$states = @{ 1 = 'Enabled'; 2 = 'Disabled'; 3 = 'NotPresent' }
$installed = @{}
Get-CimInstance Win32_OptionalFeature | ForEach-Object { $installed[$_.Name] = $_.InstallState }
foreach ($n in 'Internet-Explorer-Optional-amd64', 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2', 'NetFx3', 'SMB1Protocol') {
  $st = $installed[$n]
  $feat[$n] = if ($st -and $states.ContainsKey([int]$st)) { $states[[int]$st] } else { 'NotPresent' }
}
$f.features = $feat
$f.ps_lockdown = [Environment]::GetEnvironmentVariable('__PSLockdownPolicy', 'Machine')

# ---------- Logging
Step 'Logging'
$psp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$f.ps_logging = [ordered]@{ script_block = RegVal "$psp\ScriptBlockLogging" 'EnableScriptBlockLogging'
  module = RegVal "$psp\ModuleLogging" 'EnableModuleLogging'; transcription = RegVal "$psp\Transcription" 'EnableTranscripting' }
$f.cmdline_logging = RegVal "$sys\Audit" 'ProcessCreationIncludeCmdLine_Enabled'
$audit = [ordered]@{}
(auditpol /get /category:* /r | ConvertFrom-Csv) | ForEach-Object { $audit[$_.Subcategory] = $_.'Inclusion Setting' }
$f.auditpol = $audit
$f.security_log_max_mb = [int]((Get-WinEvent -ListLog Security).MaximumSizeInBytes / 1MB)

# ---------- Browsers, PDF
Step 'Browsers, PDF'
$edge = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; $chr = 'HKLM\SOFTWARE\Policies\Google\Chrome'
function Forcelist($p) { $o = @(); $k = Get-Item ("Registry::$p\ExtensionInstallForcelist"); if ($k) { foreach ($v in $k.GetValueNames()) { $o += $k.GetValue($v) } }; return $o }
$f.browsers = [ordered]@{
  edge_policy_count = (Get-Item "Registry::$edge").ValueCount; chrome_policy_count = (Get-Item "Registry::$chr").ValueCount
  edge_smartscreen = RegVal $edge 'SmartScreenEnabled'; edge_smartscreen_override = RegVal $edge 'PreventSmartScreenPromptOverride'
  edge_forcelist = Forcelist $edge; chrome_forcelist = Forcelist $chr
  chrome_safebrowsing = RegVal $chr 'SafeBrowsingProtectionLevel'
}
$ar = 'HKLM\SOFTWARE\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown'; $aa = 'HKLM\SOFTWARE\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown'
$f.pdf = [ordered]@{ reader_protected_mode = RegVal $ar 'bProtectedMode'; reader_enhanced_security = RegVal $ar 'bEnhancedSecurityStandalone'
  acrobat_protected_mode = RegVal $aa 'bProtectedMode' }

# ---------- Network / misc hardening
Step 'Network / misc hardening'
$f.llmnr = RegVal 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$f.smb = [ordered]@{
  server_signing = RegVal 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature'
  client_signing = RegVal 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature'
  smb1_server = (Get-SmbServerConfiguration).EnableSMB1Protocol }
$exp = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$f.autorun = [ordered]@{ no_drive_type = RegVal $exp 'NoDriveTypeAutoRun'; no_autorun = RegVal $exp 'NoAutorun' }
$f.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled; log_blocked = $_.LogBlocked.ToString() } })
$ts = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
$f.rdp = [ordered]@{ deny = RegVal $ts 'fDenyTSConnections'; nla = RegVal "$ts\WinStations\RDP-Tcp" 'UserAuthentication' }
try { $f.secure_boot = Confirm-SecureBootUEFI } catch { $f.secure_boot = $null }
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
$f.bitlocker = if ($bl) { [ordered]@{ protection = $bl.ProtectionStatus.ToString(); method = $bl.EncryptionMethod.ToString() } } else { $null }
$na = net accounts
$acc = [ordered]@{}
foreach ($l in $na) { if ($l -match '^(.+?):\s+(.+)$') { $acc[$Matches[1].Trim()] = $Matches[2].Trim() } }
$f.net_accounts = $acc

# ---------- Backups
Step 'Backups'
# Runs a program with no console input and a time limit; returns its output, or $null if it was too slow.
function RunLimited($exe, $arguments, $seconds) {
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo $exe, $arguments
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEndAsync(); $null = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($seconds * 1000)) { try { $p.Kill() } catch {}; return $null }
    return $out.Result
  } catch { return $null }
}
$f.backup = [ordered]@{
  wbadmin_last = $null; shadow_copies = @(Get-CimInstance Win32_ShadowCopy -OperationTimeoutSec 60).Count
  file_history = (Get-Service fhsvc).Status.ToString() }
# wbadmin can wait forever on machines without Windows Server Backup configured, so it gets 60 seconds.
if (Get-Service wbengine) {
  $wb = (RunLimited "$env:windir\System32\wbadmin.exe" 'get versions' 60) -split "`r?`n" | Select-String 'Backup time:' | Select-Object -Last 1
  if ($wb) { $f.backup.wbadmin_last = ($wb.ToString() -replace '.*Backup time:\s*', '') }
}
$f.backup_agents = @($apps | Where-Object { $_.name -match 'Veeam|Acronis|Backup Exec|Commvault|Datto|Carbonite|Backblaze|Rubrik|Cohesity|Arcserve|MSP360|CloudBerry|Druva|Nakivo|Altaro|Macrium' } | ForEach-Object { $_.name })

Step 'done'
$f | ConvertTo-Json -Depth 6 -Compress
