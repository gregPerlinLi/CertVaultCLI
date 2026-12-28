# Installs cvcli on Windows:
#
#   irm https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.ps1 | iex
#
# CVCLI_VERSION      version to install, e.g. 4.0.0; the newest by default
# CVCLI_INSTALL_DIR  target directory; %LOCALAPPDATA%\Programs\cvcli by default
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$repo = 'gregPerlinLi/CertVaultCLI'

$version = $env:CVCLI_VERSION
if (-not $version) {
    # A final version when there is one, else the newest pre-release
    try { $release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" }
    catch { $release = @(Invoke-RestMethod "https://api.github.com/repos/$repo/releases?per_page=1")[0] }
    $version = $release.tag_name
}
$version = $version -replace '^v', ''
$processor = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch = if ($processor -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
$file = "cvcli-$version-windows-$arch.zip"
$base = "https://github.com/$repo/releases/download/v$version"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
    Write-Host "Downloading cvcli $version (windows, $arch)"
    Invoke-WebRequest "$base/$file" -OutFile "$tmp\$file" -UseBasicParsing
    Invoke-WebRequest "$base/SHA256SUMS" -OutFile "$tmp\SHA256SUMS" -UseBasicParsing
    $wanted = (Get-Content "$tmp\SHA256SUMS" | Where-Object { $_ -match [Regex]::Escape($file) + '$' }) -split ' ' | Select-Object -First 1
    if (-not $wanted -or (Get-FileHash "$tmp\$file" -Algorithm SHA256).Hash -ne $wanted) {
        throw "The checksum of $file does not match"
    }
    Expand-Archive "$tmp\$file" $tmp -Force
    $dir = if ($env:CVCLI_INSTALL_DIR) { $env:CVCLI_INSTALL_DIR } else { "$env:LOCALAPPDATA\Programs\cvcli" }
    New-Item -ItemType Directory $dir -Force | Out-Null
    Copy-Item "$tmp\cvcli.exe" "$dir\cvcli.exe" -Force
}
finally {
    Remove-Item $tmp -Recurse -Force
}

$path = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($path -split ';') -notcontains $dir) {
    [Environment]::SetEnvironmentVariable('Path', "$path;$dir".TrimStart(';'), 'User')
    $env:Path += ";$dir"
}
Write-Host "Installed $dir\cvcli.exe"
Write-Host 'Next: cvcli login <address of your server>'
