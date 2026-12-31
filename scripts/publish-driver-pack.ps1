# Publish or update an online PLC driver / ActiveX pack on bapp234/mcgs-recovery-tool-releases.
# Usage:
#   .\scripts\publish-driver-pack.ps1 -Id "codesys_freetag" -Name "CODESYS v3 (Tag)" -Kind "driver" `
#       -SourceDir "D:\McgsPro\Drivers\PLC\Codesys\Codesys v3_自由标签" `
#       -Matches @("codesystag.ui","CODESYS_以太网_自由标签") `
#       -Targets @("Drivers/PLC/Codesys/Codesys v3_自由标签","Drivers/用户定制设备/codesys_以太网_自由标签")
param(
    [Parameter(Mandatory=$true)][string]$Id,
    [Parameter(Mandatory=$true)][string]$Name,
    [ValidateSet("driver","activex")][string]$Kind = "driver",
    [Parameter(Mandatory=$true)][string]$SourceDir,
    [Parameter(Mandatory=$true)][string[]]$Matches,
    [Parameter(Mandatory=$true)][string[]]$Targets,
    [string]$ReleaseTag = "drivers-pack-v1",
    [string]$Repo = "bapp234/mcgs-recovery-tool-releases"
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $SourceDir)) { throw "SourceDir not found: $SourceDir" }

$tmp = Join-Path ([IO.Path]::GetTempPath()) "mcgs_pack_pub_$Id"
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$zipPath = Join-Path $tmp "$Id.zip"

# Package files excluding .chm help manuals to keep packs compact
$py = @"
import pathlib, zipfile, sys
src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(src.rglob('*')):
        if p.is_file() and p.suffix.lower() != '.chm':
            zf.write(p, p.relative_to(src).as_posix())
"@
python -c $py $SourceDir $zipPath
if ($LASTEXITCODE -ne 0) { throw "Zip creation failed" }

$sha = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
Write-Host "Packaged $Id.zip ($([Math]::Round((Get-Item $zipPath).Length / 1KB, 1)) KB) sha256=$sha"

# Ensure release exists
gh release view $ReleaseTag --repo $Repo 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    gh release create $ReleaseTag --repo $Repo --title "MCGS Online Driver & ActiveX Packs" --notes "Online driver & ActiveX component packs for MCGS Recovery Tool"
    if ($LASTEXITCODE -ne 0) { throw "Failed to create release $ReleaseTag" }
}

gh release upload $ReleaseTag $zipPath --repo $Repo --clobber
if ($LASTEXITCODE -ne 0) { throw "Failed to upload $zipPath" }

$url = "https://github.com/$Repo/releases/download/$ReleaseTag/$Id.zip"

# Fetch current drivers.json from main
$existing = gh api "repos/$Repo/contents/drivers.json" 2>$null
$shaFile = $null
$packs = @()
if ($LASTEXITCODE -eq 0 -and $existing) {
    $meta = $existing | ConvertFrom-Json
    $shaFile = $meta.sha
    $rawJson = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($meta.content -replace '\s','')))
    $doc = $rawJson | ConvertFrom-Json
    $packs = @($doc.packs | Where-Object { $_.id -ne $Id })
}

$newEntry = [ordered]@{
    id = $Id
    name = $Name
    kind = $Kind
    matches = $Matches
    targets = $Targets
    url = $url
    sha256 = $sha
}
$packs += $newEntry
$outObj = [ordered]@{ version = 1; packs = $packs }
$outJson = $outObj | ConvertTo-Json -Depth 6
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($outJson))

$body = [ordered]@{
    message = "chore(drivers): update pack $Id"
    content = $b64
    branch = "main"
}
if ($shaFile) { $body.sha = $shaFile }
$bodyPath = Join-Path $tmp "api_body.json"
[IO.File]::WriteAllText($bodyPath, ($body | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
gh api --method PUT "repos/$Repo/contents/drivers.json" --input $bodyPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to update drivers.json" }

Remove-Item -Recurse -Force $tmp
Write-Host "Published $Id -> $url"
