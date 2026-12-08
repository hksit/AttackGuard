# Authenticode-sign files with a code-signing certificate (OV or EV) and a timestamp.
# Used by CI when WINDOWS_CERT_PFX_BASE64 is set; can also be run by hand:
#   .\sign.ps1 -Files attackguard-pro.exe -PfxBase64 (Get-Content cert.b64) -Password '...'
# EV certificates on a hardware token / cloud HSM (now the norm) use their vendor's signing tool instead;
# replace the signtool line with that tool's command.
param([string[]]$Files, [string]$PfxBase64, [string]$Password, [string]$Timestamp = "http://timestamp.digicert.com")
$ErrorActionPreference = "Stop"
$pfx = Join-Path $env:RUNNER_TEMP "codesign.pfx"
[IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($PfxBase64))
try {
  $signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
  foreach ($f in $Files) {
    & $signtool.FullName sign /f $pfx /p $Password /fd SHA256 /tr $Timestamp /td SHA256 /d "AttackGuard Pro" $f
    if ($LASTEXITCODE -ne 0) { throw "signing $f failed" }
    & $signtool.FullName verify /pa /v $f
  }
} finally { Remove-Item $pfx -Force }
