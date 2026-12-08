# Builds dist\AttackGuard-<ver>-windows-x64-setup.exe on Windows.
# Needs: Python 3.11+, Inno Setup 6 (winget install JRSoftware.InnoSetup), internet (downloads WinSW once).
# Optional signing: set $env:WINDOWS_SIGN_CERT_THUMBPRINT to your code-signing certificate thumbprint.
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $root
$ver = (Select-String -Path attackguard\__init__.py -Pattern '__version__ = "(.*)"').Matches[0].Groups[1].Value
$parts = ($ver.Split('.') + @('0','0','0'))[0..3] -join ', '
(Get-Content packaging\windows\version_info.txt) -replace '\(0, 1, 0, 0\)', "($parts)" -replace "'0\.1\.0'", "'$ver'" |
  Set-Content packaging\windows\version_info.generated.txt

python -m pip install --upgrade pyinstaller "cryptography>=42" | Out-Null
(Get-Content packaging\attackguard.spec) -replace 'version_info\.txt', 'version_info.generated.txt' | Set-Content packaging\attackguard.generated.spec
python -m PyInstaller packaging\attackguard.generated.spec --noconfirm --distpath dist --workpath build

# WinSW service wrapper (MIT license), pinned version + checksum
$winsw = "packaging\windows\WinSW-x64.exe"
if (-not (Test-Path $winsw)) {
  Invoke-WebRequest "https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW-x64.exe" -OutFile $winsw
}
$expected = "05B82D46AD331CC16BDC00DE5C6332C1EF818DF8CEEFCD49C726553209B3A0DA"
if ((Get-FileHash $winsw -Algorithm SHA256).Hash -ne $expected) { Remove-Item $winsw; throw "WinSW checksum mismatch - download rejected" }

$thumb = $env:WINDOWS_SIGN_CERT_THUMBPRINT
if ($thumb) {
  $signtool = (Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Select-Object -Last 1).FullName
  & $signtool sign /sha1 $thumb /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 dist\attackguard\attackguard.exe $winsw
}

$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if ($thumb) {
  & $iscc "/DAppVersion=$ver" "/DSignTool=1" "/Sagsign=$signtool sign /sha1 $thumb /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `$f" packaging\windows\attackguard.iss
} else {
  & $iscc "/DAppVersion=$ver" packaging\windows\attackguard.iss
}
Write-Host "Built dist\AttackGuard-$ver-windows-x64-setup.exe"
