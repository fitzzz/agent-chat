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
  $Dest = Join-Path $env:LOCALAPPDATA 'Programs\__SLUG__'
  New-Item -ItemType Directory -Force -Path $Dest | Out-Null
  $Zip = Join-Path ([IO.Path]::GetTempPath()) "$Cli-windows-x86_64.zip"
  Invoke-WebRequest -UseBasicParsing -Uri "$Releases/$Cli-windows-x86_64.zip" -OutFile $Zip
  Expand-Archive -Force -Path $Zip -DestinationPath $Dest
  Remove-Item $Zip
  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (-not ($UserPath -split ';' -contains $Dest)) {
    [Environment]::SetEnvironmentVariable('Path', "$UserPath;$Dest", 'User')
  }
  $env:Path = "$env:Path;$Dest"
}

& $Cli setup --server $Server
