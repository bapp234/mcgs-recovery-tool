# Roll back public update.json on bapp234/mcgs-recovery-tool-releases to a previous stable release tag.
# Usage:
#   .\scripts\rollback-release.ps1 -TargetVersion "1.3.3" [-Notes "Tam lui ve v1.3.3"]
param(
    [Parameter(Mandatory=$true)][string]$TargetVersion,
    [string]$Notes = "",
    [string]$Repo = "bapp234/mcgs-recovery-tool-releases"
)

$ErrorActionPreference = 'Stop'
$ver = $TargetVersion.TrimStart('v')
$tag = "v$ver"
$assetName = "MCGS-Recovery-Tool.exe"

Write-Host "Checking GitHub release $tag on $Repo..."
$relJson = gh release view $tag --repo $Repo --json tagName,assets 2>$null
if ($LASTEXITCODE -ne 0 -or -not $relJson) {
    throw "Release $tag not found on $Repo."
}
$rel = $relJson | ConvertFrom-Json
$asset = $rel.assets | Where-Object { $_.name -eq $assetName } | Select-Object -First 1
if (-not $asset) {
    throw "Asset $assetName not found in release $tag on $Repo."
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) "mcgs_rollback_$ver"
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

try {
    Write-Host "Downloading $assetName from $tag to compute verified SHA-256..."
    gh release download $tag --repo $Repo --pattern $assetName --dir $tmp --clobber | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $assetName from $tag" }
    $exePath = Join-Path $tmp $assetName
    $sha = (Get-FileHash -Algorithm SHA256 $exePath).Hash.ToLowerInvariant()
    $url = "https://github.com/$Repo/releases/download/$tag/$assetName"

    $meta = gh api "repos/$Repo/contents/update.json" | ConvertFrom-Json
    $payloadObj = [ordered]@{
        sha256  = $sha
        version = $ver
        url     = $url
        notes   = $Notes
    }
    $payloadJson = ($payloadObj | ConvertTo-Json -Depth 4) + "`n"
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payloadJson))

    $body = [ordered]@{
        message = "revert(release): rollback update.json to $tag"
        content = $b64
        sha     = $meta.sha
        branch  = "main"
    }
    $bodyPath = Join-Path $tmp "body.json"
    [IO.File]::WriteAllText($bodyPath, ($body | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
    gh api --method PUT "repos/$Repo/contents/update.json" --input $bodyPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to update update.json on $Repo" }

    Write-Host "Rollback complete: update.json now points to $tag ($url, sha256=$sha)"
} finally {
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
}
