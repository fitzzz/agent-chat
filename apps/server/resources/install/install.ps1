# agent-chat installer for Windows, served by this server with its URL pre-filled.
# Usage: irm __SERVER_URL__/install.ps1 | iex
$ErrorActionPreference = 'Stop'
$Server = if ($env:__ENV_SERVER__) { $env:__ENV_SERVER__ } else { '__SERVER_URL__' }
$Releases = '__RELEASES_URL__'
$Cli = '__CLI_BIN__'

if (-not (Get-Command $Cli -ErrorAction SilentlyContinue)) {
  if (-not $Releases) {
    Write-Error "$Cli is not installed and this server publishes no release URL. Install $Cli from your team's release page, then run: $Cli setup --server $Server"
  }
  $Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
  $Dest = Join-Path $env:LOCALAPPDATA 'Programs\__SLUG__'
  New-Item -ItemType Directory -Force -Path $Dest | Out-Null
  $Zip = Join-Path ([IO.Path]::GetTempPath()) "$Cli-windows-$Arch.zip"
  Invoke-WebRequest -UseBasicParsing -Uri "$Releases/$Cli-windows-$Arch.zip" -OutFile $Zip
  Expand-Archive -Force -Path $Zip -DestinationPath $Dest
  Remove-Item $Zip
  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $Parts = if ([string]::IsNullOrEmpty($UserPath)) { @() } else { $UserPath -split ';' | Where-Object { $_ } }
  if (-not ($Parts -contains $Dest)) {
    $NewPath = ($Parts + $Dest) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
  }
  $env:Path = if ([string]::IsNullOrEmpty($env:Path)) { $Dest } else { "$env:Path;$Dest" }
}

& $Cli setup --server $Server
