& {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"

    # PowerShell 5.1 defaults to older TLS versions; GitHub requires TLS 1.2+.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $Repo = "mattpjohnston/latis"
    $Arch = if ([Environment]::Is64BitOperatingSystem) {
        $envArch = $env:PROCESSOR_ARCHITECTURE
        if ($envArch -eq "ARM64") { "arm64" } else { "amd64" }
    } else {
        throw "Unsupported 32-bit Windows architecture."
    }
    $RawInstallDir = if ($env:LATIS_INSTALL_DIR) { $env:LATIS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\latis" }
    $InstallDir = [System.IO.Path]::GetFullPath($RawInstallDir)
    $RootDir = [System.IO.Path]::GetPathRoot($InstallDir)
    if ($InstallDir -ne $RootDir) {
        $InstallDir = $InstallDir.TrimEnd('\', '/')
    }

    $Headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "latis-installer" }
    $Token = if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } elseif ($env:GH_TOKEN) { $env:GH_TOKEN } else { $null }
    if ($Token) {
        $Headers["Authorization"] = "Bearer $Token"
    }

    function Resolve-LatestTag {
        try {
            $latest = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
            if ($latest -and $latest.tag_name) {
                return [string]$latest.tag_name
            }
        } catch {
            $resp = if ($_.Exception.PSObject.Properties["Response"]) { $_.Exception.Response } else { $null }
            if (-not $resp -or [int]$resp.StatusCode -ne 404) {
                throw
            }
        }
        $releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases?per_page=20" -Headers $Headers
        $published = @($releases | Where-Object { -not $_.draft })
        $stable = @($published | Where-Object { -not $_.prerelease })
        $chosen = if ($stable.Count -gt 0) { $stable[0] } elseif ($published.Count -gt 0) { $published[0] } else { $null }
        if (-not $chosen -or -not $chosen.tag_name) {
            throw "Failed to resolve latest release tag from GitHub."
        }
        return [string]$chosen.tag_name
    }

    function Add-UserPathEntry([string]$Entry) {
        $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
        if (-not $envKey) {
            throw "Unable to open HKCU\Environment for writing."
        }
        try {
            $raw = $envKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($envKey.GetValueNames() -contains "Path") {
                $kind = $envKey.GetValueKind("Path")
            }
            $parts = @()
            if ($raw) {
                $parts = @([string]$raw -split ";" | Where-Object { $_ })
            }
            $normalizedParts = $parts | ForEach-Object { $_.TrimEnd('\', '/') }
            if ($normalizedParts -inotcontains $Entry) {
                $newValue = (@($parts) + $Entry) -join ";"
                $envKey.SetValue("Path", $newValue, $kind)
                Write-Host "Added $Entry to your User PATH. Open a new terminal to pick it up."
            }
        } finally {
            $envKey.Close()
        }
    }

    if ($env:LATIS_VERSION) {
        $Tag = $env:LATIS_VERSION.Trim()
        if ($Tag -notmatch '^[vV]') { $Tag = "v$Tag" }
        if ($Tag.StartsWith("V")) { $Tag = "v" + $Tag.Substring(1) }
    } else {
        $Tag = Resolve-LatestTag
    }

    if ($Tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
        throw "Invalid release tag '$Tag' (expected vX.Y.Z or vX.Y.Z-pre)."
    }

    $Ver = $Tag.Substring(1)
    $Archive = "latis_${Ver}_windows_${Arch}.zip"
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
    $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("latis-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

    try {
        $ArchivePath = Join-Path $TempDir $Archive
        $SumsPath = Join-Path $TempDir "SHA256SUMS.txt"
        Write-Host "Downloading $Archive ($Tag)..."
        Invoke-WebRequest -Uri "$BaseUrl/$Archive" -Headers $Headers -OutFile $ArchivePath -UseBasicParsing
        try {
            Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -Headers $Headers -OutFile $SumsPath -UseBasicParsing
        } catch {
            $resp = if ($_.Exception.PSObject.Properties["Response"]) { $_.Exception.Response } else { $null }
            if (-not $resp -or [int]$resp.StatusCode -ne 404) {
                throw
            }
            # Releases prior to the unified naming contract published checksums.txt.
            Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -Headers $Headers -OutFile $SumsPath -UseBasicParsing
        }

        $Expected = $null
        foreach ($line in Get-Content $SumsPath) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                $name = ($Matches[2].Trim() -replace '^\./', '')
                if ($name -eq $Archive) {
                    $Expected = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $Expected) {
            throw "$Archive missing from checksum file."
        }

        $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "SHA-256 mismatch for $Archive.`n  expected: $Expected`n  actual:   $Actual"
        }

        $ExtractDir = Join-Path $TempDir "extract"
        Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
        $ExeSrc = Join-Path $ExtractDir "latis.exe"
        if (-not (Test-Path $ExeSrc -PathType Leaf)) {
            throw "Extracted archive did not contain latis.exe."
        }

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        Copy-Item -Path $ExeSrc -Destination (Join-Path $InstallDir "latis.exe") -Force

        Add-UserPathEntry $InstallDir

        Write-Host "Installed latis $Tag to $InstallDir\latis.exe"
    } finally {
        if (Test-Path $TempDir) {
            Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
