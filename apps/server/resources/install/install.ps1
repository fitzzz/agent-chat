# __DISPLAY_NAME__ installer for Windows, served by this server with its URL pre-filled.
# Usage: irm '__SERVER_URL__/install.ps1' | iex
param(
  [switch]$NoSetup,
  [switch]$AllowOriginChange
)
$ErrorActionPreference = 'Stop'
$Server = if ($env:__ENV_SERVER__) { $env:__ENV_SERVER__ } else { '__SERVER_URL__' }
$Releases = '__RELEASES_URL__'
$Cli = '__CLI_BIN__'
$RequiredBins = @('__CLI_BIN__.exe', '__DAEMON_BIN__.exe', '__MCP_BIN__.exe', '__INSTALLER_BIN__.exe')
$OptionalBins = @('__TRAY_BIN__.exe')
$AllowedBins = $RequiredBins + $OptionalBins
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Test-ValidUrl([string]$Url) {
  if (-not $Url) { return $false }
  if ($Url -match '^https://[^\s''"`$;|&@]+$') { return $true }
  if ($Url -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/[^\s''"`$;|&]*)?$') { return $true }
  return $false
}

if (-not (Test-ValidUrl $Server)) {
  Write-Error "Invalid server URL (must be credential-free https:// or loopback http://): $Server"
}
$Server = $Server.TrimEnd('/')

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\__SLUG__'
$StateDir = Join-Path $env:APPDATA 'agentchat\agent-chat\data\state'
$InstalledCliPath = Join-Path $Dest "$Cli.exe"
$IsUpgrade = Test-Path $InstalledCliPath

if ($Releases) {
  if (-not (Test-ValidUrl $Releases)) {
    Write-Error "Release URL must be credential-free https:// (or loopback http://): $Releases"
  }
  $Releases = $Releases.TrimEnd('/')
  $ReleasesOrigin = ([Uri]$Releases).GetLeftPart([UriPartial]::Authority).ToLowerInvariant()

  # Enforce TOFU release origin pin when an existing receipt is present.
  $ReceiptPath = Join-Path $StateDir 'install.json'
  if (-not $AllowOriginChange -and (Test-Path $ReceiptPath)) {
    try {
      $ExistingText = [IO.File]::ReadAllText($ReceiptPath, $Utf8NoBom).TrimStart([char]0xFEFF)
      $ExistingReceipt = $ExistingText | ConvertFrom-Json
      if ($ExistingReceipt.releases_origin -and $ExistingReceipt.releases_origin.ToLowerInvariant() -ne $ReleasesOrigin) {
        Write-Error "Release origin changed from pinned $($ExistingReceipt.releases_origin) to $ReleasesOrigin. Re-run with -AllowOriginChange if intentional."
      }
    } catch {
      if ($_.Exception.Message -like 'Release origin changed*') { throw }
    }
  }

  $Archive = "$Cli-windows-$Arch.zip"
  $Tmp = Join-Path ([IO.Path]::GetTempPath()) ("__SLUG__-install-" + [Guid]::NewGuid().ToString('N'))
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

    $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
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
        $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
        if ($unixMode -eq 0xA000) {
          throw "Archive contains symlink entry: $($entry.FullName)"
        }
      }
    } finally {
      $ZipArchive.Dispose()
    }

    New-Item -ItemType Directory -Force -Path $UnpackDir | Out-Null
    Expand-Archive -Force -Path $ZipPath -DestinationPath $UnpackDir

    # Verify all required executables exist uniquely and are non-reparse regular files BEFORE mutating $Dest.
    $StagedMap = @{}
    foreach ($bin in $AllowedBins) {
      $hits = @(Get-ChildItem -Path $UnpackDir -Recurse -File -Filter $bin)
      if ($hits.Count -gt 1) {
        throw "Release archive contains duplicate entries for $bin"
      }
      if ($hits.Count -eq 1) {
        if (($hits[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
          throw "Release archive entry $bin must not be a symlink or reparse point"
        }
        $StagedMap[$bin] = $hits[0].FullName
      }
    }
    foreach ($req in $RequiredBins) {
      if (-not $StagedMap.ContainsKey($req)) {
        throw "Release archive is missing required executable $req"
      }
    }

    New-Item -ItemType Directory -Force -Path $Dest | Out-Null

    $Delegated = $false
    if ($IsUpgrade) {
      $UnpackedCli = $StagedMap["$Cli.exe"]
      $null = & $UnpackedCli update --help 2>$null
      if ($LASTEXITCODE -eq 0) {
        & $UnpackedCli update --from $UnpackDir --bin-dir $Dest --yes
        if ($LASTEXITCODE -eq 0) {
          $Delegated = $true
        }
      }
    }

    if (-not $Delegated) {
      $TxId = "tx-" + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
      $OldDir = Join-Path (Join-Path $Dest '.agentchat-old') $TxId
      $MovedOld = @()
      $CopiedNew = @()
      try {
        foreach ($bin in $AllowedBins) {
          if (-not $StagedMap.ContainsKey($bin)) { continue }
          $targetPath = Join-Path $Dest $bin
          if (Test-Path $targetPath) {
            New-Item -ItemType Directory -Force -Path $OldDir | Out-Null
            Move-Item -Force -Path $targetPath -Destination (Join-Path $OldDir $bin)
            $MovedOld += $bin
          }
        }
        foreach ($bin in $AllowedBins) {
          if (-not $StagedMap.ContainsKey($bin)) { continue }
          $targetPath = Join-Path $Dest $bin
          Copy-Item -Force -Path $StagedMap[$bin] -Destination $targetPath
          $CopiedNew += $bin
        }
      } catch {
        foreach ($bin in $CopiedNew) {
          Remove-Item -Force -Path (Join-Path $Dest $bin) -ErrorAction SilentlyContinue
        }
        foreach ($bin in $MovedOld) {
          $oldPath = Join-Path $OldDir $bin
          if (Test-Path $oldPath) {
            Move-Item -Force -Path $oldPath -Destination (Join-Path $Dest $bin) -ErrorAction SilentlyContinue
          }
        }
        throw
      }

      New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
      if ($Server) {
        [IO.File]::WriteAllText((Join-Path $StateDir 'server_url'), "$Server`n", $Utf8NoBom)
      }
      $InstalledAtMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
      $Receipt = [ordered]@{
        receipt_version = 1
        channel = 'script'
        bin_dir = $Dest
        server_url = $Server
        releases_url = $Releases
        releases_origin = $ReleasesOrigin
        installed_at_ms = $InstalledAtMs
        current = [ordered]@{
          version = $Version
          archive_sha256 = $ActualHash
          tx_id = $TxId
        }
        binaries = @($CopiedNew)
      }
      $ReceiptJson = ($Receipt | ConvertTo-Json -Depth 4) + "`n"
      [IO.File]::WriteAllText($ReceiptPath, $ReceiptJson, $Utf8NoBom)

      if ($IsUpgrade) {
        Write-Host "Installed updated binaries in $Dest. Restart __DAEMON_BIN__ if it was already running."
      }
    }

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    [string[]]$Parts = @(if ([string]::IsNullOrEmpty($UserPath)) { } else { $UserPath -split ';' | Where-Object { $_ } })
    if (-not ($Parts -contains $Dest)) {
      $NewPath = (@($Parts) + $Dest) -join ';'
      [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    }
    $env:Path = if ([string]::IsNullOrEmpty($env:Path)) { $Dest } else { "$Dest;$env:Path" }
  } finally {
    Remove-Item -Recurse -Force -Path $Tmp -ErrorAction SilentlyContinue
  }
} elseif (-not (Test-Path $InstalledCliPath) -and -not (Get-Command $Cli -ErrorAction SilentlyContinue)) {
  Write-Error "$Cli is not installed and this server publishes no release URL. Install $Cli from your team's release page, then run: $Cli setup --server $Server"
}

$FinalCli = if (Test-Path $InstalledCliPath) { $InstalledCliPath } else { $Cli }
if (-not $NoSetup -and -not $IsUpgrade -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
  & $FinalCli setup --server $Server
} elseif (-not $IsUpgrade) {
  Write-Host "Installed $Cli. Run: & '$FinalCli' setup --server '$Server'"
}
