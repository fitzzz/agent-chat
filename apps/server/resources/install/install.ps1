# agent-chat installer for Windows, served by this server with its URL pre-filled.
# Usage: irm __SERVER_URL__/install.ps1 | iex
$ErrorActionPreference = 'Stop'
$Server = if ($env:__ENV_SERVER__) { $env:__ENV_SERVER__ } else { '__SERVER_URL__' }
$Releases = '__RELEASES_URL__'
$Cli = '__CLI_BIN__'
$AllowedBins = @('agentchat.exe', 'agentchatd.exe', 'agentchat-mcp.exe', 'agentchat-tray.exe', 'agentchat-install.exe')

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\__SLUG__'
$StateDir = Join-Path $env:APPDATA 'agentchat\agent-chat\data\state'

if ($Releases) {
  $Archive = "$Cli-windows-$Arch.zip"
  $Tmp = Join-Path ([IO.Path]::GetTempPath()) ("agentchat-install-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
  try {
    $SumsPath = Join-Path $Tmp 'SHA256SUMS'
    $ZipPath = Join-Path $Tmp $Archive
    $UnpackDir = Join-Path $Tmp 'unpack'

    $Version = ''
    try {
      $VerText = (Invoke-WebRequest -UseBasicParsing -Uri "$Releases/version.txt").Content
      if ($VerText) { $Version = ($VerText.Trim() -split '\s+')[0] }
    } catch {}

    Invoke-WebRequest -UseBasicParsing -Uri "$Releases/SHA256SUMS" -OutFile $SumsPath
    Invoke-WebRequest -UseBasicParsing -Uri "$Releases/$Archive" -OutFile $ZipPath

    $ExpectedHash = $null
    foreach ($line in (Get-Content -Path $SumsPath)) {
      $trimmed = $line.Trim()
      if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
      $parts = $trimmed -split '\s+', 2
      if ($parts.Length -eq 2) {
        $name = $parts[1].TrimStart('*')
        if ($name.StartsWith('./')) { $name = $name.Substring(2) }
        if ($name -eq $Archive) {
          $ExpectedHash = $parts[0].ToLowerInvariant()
          break
        }
      }
    }
    if (-not $ExpectedHash) {
      throw "SHA256SUMS has no entry for $Archive"
    }

    $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
      throw "SHA-256 mismatch for $Archive (expected $ExpectedHash, got $ActualHash)"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ZipArchive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
      foreach ($entry in $ZipArchive.Entries) {
        $norm = $entry.FullName.Replace('\', '/')
        if ($norm.StartsWith('/') -or $norm.Contains('..') -or ($norm.Length -ge 2 -and $norm[1] -eq ':')) {
          throw "Archive contains unsafe path: $($entry.FullName)"
        }
      }
    } finally {
      $ZipArchive.Dispose()
    }

    New-Item -ItemType Directory -Force -Path $UnpackDir | Out-Null
    Expand-Archive -Force -Path $ZipPath -DestinationPath $UnpackDir
    New-Item -ItemType Directory -Force -Path $Dest | Out-Null

    $TxId = "tx-" + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $OldDir = Join-Path (Join-Path $Dest '.agentchat-old') $TxId
    $Installed = @()

    foreach ($bin in $AllowedBins) {
      $found = Get-ChildItem -Path $UnpackDir -Recurse -File -Filter $bin | Select-Object -First 1
      if ($found) {
        $targetPath = Join-Path $Dest $bin
        if (Test-Path $targetPath) {
          New-Item -ItemType Directory -Force -Path $OldDir | Out-Null
          Move-Item -Force -Path $targetPath -Destination (Join-Path $OldDir $bin)
        }
        Copy-Item -Force -Path $found.FullName -Destination $targetPath
        $Installed += $bin
      }
    }

    if (-not ($Installed -contains "$Cli.exe")) {
      throw "Release archive is missing required binary $Cli.exe"
    }

    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    if ($Server) {
      Set-Content -Path (Join-Path $StateDir 'server_url') -Value $Server -Encoding UTF8
    }
    $ReleasesOrigin = ([Uri]$Releases).GetLeftPart([UriPartial]::Authority)
    $Receipt = [ordered]@{
      receipt_version = 1
      channel = 'script'
      bin_dir = $Dest
      server_url = $Server
      releases_url = $Releases
      releases_origin = $ReleasesOrigin
      current = [ordered]@{
        version = $Version
        archive_sha256 = $ActualHash
        tx_id = $TxId
      }
      binaries = $Installed
    }
    $Receipt | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $StateDir 'install.json') -Encoding UTF8

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Parts = if ([string]::IsNullOrEmpty($UserPath)) { @() } else { $UserPath -split ';' | Where-Object { $_ } }
    if (-not ($Parts -contains $Dest)) {
      $NewPath = ($Parts + $Dest) -join ';'
      [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    }
    $env:Path = if ([string]::IsNullOrEmpty($env:Path)) { $Dest } else { "$env:Path;$Dest" }
  } finally {
    Remove-Item -Recurse -Force -Path $Tmp -ErrorAction SilentlyContinue
  }
} elseif (-not (Get-Command $Cli -ErrorAction SilentlyContinue)) {
  Write-Error "$Cli is not installed and this server publishes no release URL. Install $Cli from your team's release page, then run: $Cli setup --server $Server"
}

& $Cli setup --server $Server
