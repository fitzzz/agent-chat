# __DISPLAY_NAME__ installer for Windows, served by this server with its URL pre-filled.
# Usage: irm '__SERVER_URL__/install.ps1' | iex
$ErrorActionPreference = 'Stop'
$Server = if ($env:__ENV_SERVER__) { $env:__ENV_SERVER__ } else { '__SERVER_URL__' }
$Releases = '__RELEASES_URL__'
$Cli = '__CLI_BIN__'

if (-not ($Server -match '^https://[^\s''"`$;|&]+$' -or $Server -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/[^\s''"`$;|&]*)?$')) {
  Write-Error "Invalid server URL: $Server"
}
$Server = $Server.TrimEnd('/')

if (-not (Get-Command $Cli -ErrorAction SilentlyContinue)) {
  if (-not $Releases) {
    Write-Error "$Cli is not installed and this server publishes no release URL. Install $Cli from your team's release page, then run: $Cli setup --server $Server"
  }
  if (-not ($Releases -match '^https://[^\s''"`$;|&]+$' -or $Releases -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/[^\s''"`$;|&]*)?$')) {
    Write-Error "Release URL must use https://: $Releases"
  }
  $Releases = $Releases.TrimEnd('/')
  $Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
  $Archive = "$Cli-windows-$Arch.zip"
  $Dest = Join-Path $env:LOCALAPPDATA 'Programs\__SLUG__'
  $Stage = Join-Path ([IO.Path]::GetTempPath()) ("__SLUG__-install-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $Stage | Out-Null
  try {
    $SumsFile = Join-Path $Stage 'SHA256SUMS'
    $Zip = Join-Path $Stage $Archive
    $Unpack = Join-Path $Stage 'unpack'
    Invoke-WebRequest -UseBasicParsing -Uri "$Releases/SHA256SUMS" -OutFile $SumsFile
    Invoke-WebRequest -UseBasicParsing -Uri "$Releases/$Archive" -OutFile $Zip

    $WantHash = $null
    foreach ($Line in Get-Content -Path $SumsFile) {
      if ($Line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -eq $Archive) {
        $WantHash = $Matches[1].ToLowerInvariant()
        break
      }
    }
    if (-not $WantHash) {
      Write-Error "Archive $Archive is missing from SHA256SUMS."
    }
    $GotHash = (Get-FileHash -Algorithm SHA256 -Path $Zip).Hash.ToLowerInvariant()
    if ($GotHash -ne $WantHash) {
      Write-Error "Checksum mismatch for $Archive (expected $WantHash, got $GotHash)."
    }

    Expand-Archive -Force -Path $Zip -DestinationPath $Unpack
    $CliFile = Get-ChildItem -Path $Unpack -Recurse -File -Filter "$Cli.exe" | Select-Object -First 1
    if (-not $CliFile) {
      Write-Error "Required executable $Cli.exe is missing from $Archive."
    }
    New-Item -ItemType Directory -Force -Path $Dest | Out-Null
    Get-ChildItem -Path $CliFile.DirectoryName -File -Filter '*.exe' | ForEach-Object {
      Copy-Item -Force -Path $_.FullName -Destination (Join-Path $Dest $_.Name)
    }
  } finally {
    Remove-Item -Recurse -Force -Path $Stage -ErrorAction SilentlyContinue
  }

  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  [string[]]$Parts = @(if ([string]::IsNullOrEmpty($UserPath)) { } else { $UserPath -split ';' | Where-Object { $_ } })
  if (-not ($Parts -contains $Dest)) {
    $NewPath = (@($Parts) + $Dest) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
  }
  $env:Path = if ([string]::IsNullOrEmpty($env:Path)) { $Dest } else { "$env:Path;$Dest" }
}

& $Cli setup --server $Server
