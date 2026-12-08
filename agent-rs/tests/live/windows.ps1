# Live test of a built attackguard-pro.exe on Windows. Run in an elevated PowerShell:
#   tests\live\windows.ps1 -Bin target\release
param([string]$Bin = "target\release")
$ErrorActionPreference = "Continue"
$Bin = (Resolve-Path $Bin).Path
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path
$env:ATTACKGUARD_PRO_DATA = "C:\agp-live-data"
$Prot = "C:\agp-protected"
Remove-Item -Recurse -Force $env:ATTACKGUARD_PRO_DATA, $Prot -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $env:ATTACKGUARD_PRO_DATA, $Prot | Out-Null
$script:Fail = 0
function Step($t) { Write-Host ""; Write-Host "=== $t" }
function Check($name, $ok) { if ($ok) { Write-Host "PASS: $name" } else { Write-Host "FAIL: $name"; $script:Fail = 1 } }
$Exe = Join-Path $Bin "attackguard-pro.exe"
$env:ATTACKGUARD_PRO_DEBUG = "1"
function Start-Agent($secs, $tag) {
  $log = "$env:ATTACKGUARD_PRO_DATA\agent-$tag.log"
  $p = Start-Process -FilePath $Exe -ArgumentList "run","--protect",$Prot,"--seconds",$secs -RedirectStandardError $log -RedirectStandardOutput "$log.out" -PassThru -WindowStyle Hidden
  Start-Sleep 10
  Get-Content $log | Select-String "sensor|ETW"
  return $p
}
function Stop-Agent($p) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }; Start-Sleep 2 }
function Run-Victim($command) {
  # .NET Process.Start: if the agent kills the process while Windows is still starting it, the start itself
  # fails ("side-by-side configuration is incorrect") - that also counts as stopped.
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo "powershell.exe", "-NoProfile -Command `"$command`""
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $v = [System.Diagnostics.Process]::Start($psi)
  } catch { Write-Host "killed while starting: $($_.Exception.Message)"; return $true }
  Start-Sleep 6
  $killed = $v.HasExited
  if ($killed) { Write-Host ("exit code 0x{0:X}" -f $v.ExitCode) } else { Write-Host "still running"; $v.Kill() }
  return $killed
}

Step "version and licence (none installed)"
& $Exe --version
& $Exe license show

Step "1. free tier: simulation is detected, not stopped"
$a = Start-Agent 50 free
& $Exe simulate --dir "$Prot\free-sim" --files 40 --rate 20; $rc = $LASTEXITCODE
Start-Sleep 2; Stop-Agent $a
Get-Content "$env:ATTACKGUARD_PRO_DATA\agent-free.log" | Select-String "ALERT"
Check "free tier does not kill" ($rc -eq 2)
Check "free tier still alerts" ((Get-Content "$env:ATTACKGUARD_PRO_DATA\agent-free.log" -Raw) -match "Ransomware behaviour detected")

Step "2. install a Pro licence (issued with the development key)"
& "$Bin\ag-license.exe" issue --key "$Root\keys\dev-license.key" --customer "CI Test Pty Ltd" --machines 3 --expires 2030-12-31 --out "$env:ATTACKGUARD_PRO_DATA\ci-licence.json"
& $Exe license install "$env:ATTACKGUARD_PRO_DATA\ci-licence.json"

Step "2a. Pro: ransomware simulation is stopped"
$a = Start-Agent 90 pro
& $Exe simulate --dir "$Prot\pro-sim" --files 60 --rate 20; $rc = $LASTEXITCODE
Check "encryptor killed" ($rc -eq 0)

Step "2b. Pro: backup-destruction command is killed"
$v = "vss" + "admin"
Check "backup-wipe process killed" (Run-Victim "Start-Sleep 30 # $v delete shadows /all /quiet")

Step "2c. Pro: changing a decoy file is treated as ransomware"
$decoy = Get-ChildItem -Force $Prot -Filter "!AttackGuard-decoy*" | Select-Object -First 1
Write-Host "decoy: $($decoy.FullName)"
Check "decoy writer killed" (Run-Victim "Add-Content -LiteralPath '$($decoy.FullName)' 'encrypted'; Start-Sleep 30")

Step "2d. Pro: tampering with the agent's settings is stopped"
Check "tampering process killed" (Run-Victim "Set-Content -LiteralPath '$env:ATTACKGUARD_PRO_DATA\config.json' '{}'; Start-Sleep 30")
Start-Sleep 2; Stop-Agent $a
Get-Content "$env:ATTACKGUARD_PRO_DATA\agent-pro.log" | Select-String "ALERT"
Write-Host "-- file events the agent saw in its data folder:"
Get-Content "$env:ATTACKGUARD_PRO_DATA\agent-pro.log" | Select-String "\[etw\].*(agp-live-data|config.json)" | Select-Object -First 15

Step "3. encrypted journal"
& $Exe alerts -n 10
& $Exe verify-journal; Check "journal verifies" ($LASTEXITCODE -eq 0)
Check "journal holds no plain text" (-not ((Get-Content "$env:ATTACKGUARD_PRO_DATA\journal\alerts.agj" -Raw) -match "Ransomware"))
& $Exe status

Step "4. tamper protection: password and file lock"
& $Exe protect set-password "correct horse battery"
& $Exe protect lock
icacls "$env:ATTACKGUARD_PRO_DATA\license.json"
$locked = $false
try { Add-Content -LiteralPath "$env:ATTACKGUARD_PRO_DATA\license.json" "x" -ErrorAction Stop } catch { $locked = $true; Write-Host "write refused: $($_.Exception.Message)" }
Check "locked licence file cannot be changed by an administrator" $locked
& $Exe protect unlock --password "wrong password 1"; Check "wrong password refused" ($LASTEXITCODE -ne 0)
& $Exe protect unlock --password "correct horse battery" --minutes 1

Step "5. isolation (5 seconds, then released)"
$before = (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
& $Exe isolate on --console-ip 127.0.0.2 --port 8443
Get-NetFirewallRule -DisplayName "AttackGuard Pro isolation" | Select-Object DisplayName, Direction, Action | Format-Table
$during = (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
& $Exe isolate off --password "correct horse battery"
$after = (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
Write-Host "1.1.1.1:443 reachable  before=$before  isolated=$during  after=$after"
Check "isolation blocks the network and release restores it" ($before -and -not $during -and $after)

Write-Host ""
if ($script:Fail -eq 0) { Write-Host "ALL LIVE TESTS PASSED" } else { Write-Host "SOME LIVE TESTS FAILED" }
exit $script:Fail
