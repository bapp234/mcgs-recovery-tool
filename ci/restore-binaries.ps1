# Khoi phuc binary assets cho CI (va clone moi) ma khong can commit binary:
# - font/component .ui/typeinfo/linguist: giai ma base64 trong ci/binaries/
#   (connector GitHub chi push text; repo private nen de base64 la du).
# - jars: tai Maven Central dung version, kiem SHA-256 ghim san.
# Moi file deu kiem SHA-256; sai hash la dung ngay, khong build tiep.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function Sha256($path) { (Get-FileHash $path -Algorithm SHA256).Hash.ToLower() }

$manifest = Get-Content 'ci\binaries\manifest.json' -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($m in $manifest) {
    $dest = $m.path -replace '/', '\'
    New-Item -ItemType Directory -Force (Split-Path $dest -Parent) | Out-Null
    $b64 = (Get-Content "ci\binaries\$($m.b64)" -Raw) -replace '\s', ''
    [IO.File]::WriteAllBytes((Join-Path $PWD $dest), [Convert]::FromBase64String($b64))
    if ((Sha256 $dest) -ne $m.sha256) { throw "SHA-256 khong khop sau giai ma: $dest" }
    Write-Host "OK $dest ($($m.bytes) bytes)"
}

$jars = @(
    @{ name = 'jackcess-4.0.12.jar';        url = 'https://repo1.maven.org/maven2/com/healthmarketscience/jackcess/jackcess/4.0.12/jackcess-4.0.12.jar';        sha256 = 'ffa5e772cd92da56b5c84b3cb969fab421d8c4a7ca40922b61f895d6c0f66ac9' },
    @{ name = 'commons-lang3-3.18.0.jar';   url = 'https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.18.0/commons-lang3-3.18.0.jar';              sha256 = '4eeeae8d20c078abb64b015ec158add383ac581571cddc45c68f0c9ae0230720' },
    @{ name = 'commons-logging-1.2.jar';    url = 'https://repo1.maven.org/maven2/commons-logging/commons-logging/1.2/commons-logging-1.2.jar';                    sha256 = 'daddea1ea0be0f56978ab3006b8ac92834afeefbd9b7e4e6316fca57df0fa636' },
    @{ name = 'gson-2.11.0.jar';            url = 'https://repo1.maven.org/maven2/com/google/code/gson/gson/2.11.0/gson-2.11.0.jar';                                sha256 = '57928d6e5a6edeb2abd3770a8f95ba44dce45f3b23b7a9dc2b309c581552a78b' }
)
New-Item -ItemType Directory -Force 'core\jars' | Out-Null
foreach ($j in $jars) {
    $dest = "core\jars\$($j.name)"
    if (-not (Test-Path $dest) -or (Sha256 $dest) -ne $j.sha256) {
        Write-Host "Tai $($j.name) tu Maven Central..."
        Invoke-WebRequest $j.url -OutFile $dest
    }
    if ((Sha256 $dest) -ne $j.sha256) { Remove-Item $dest -Force; throw "SHA-256 jar khong khop: $($j.name)" }
    Write-Host "OK $dest"
}
Write-Host 'Binary assets day du, SHA-256 khop het.'
