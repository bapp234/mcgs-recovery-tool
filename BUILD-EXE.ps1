# Build 1 file exe cho khach: nhung Python embeddable + Temurin JRE +
# McgsJetAssembler*.class (gom class noi bo $1) bien dich san. Khach khong can cai Python/JDK.
# Chay tren Windows cua Amelia (can Rust + JDK 17+ de bien dich assembler,
# lan dau can mang tai runtime ~60MB, cache trong runtime-cache\).
param([switch]$Ci)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Fail($msg) { Write-Host "[LOI] $msg" -ForegroundColor Red; if (-not $Ci) { Read-Host 'Nhan Enter de dong' }; exit 1 }
function Sha256($path) { (Get-FileHash $path -Algorithm SHA256).Hash.ToLower() }

# --- Rust ---
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { Fail 'Chua co Rust. Cai tu https://rustup.rs roi chay lai.' }

# --- Cap khoa license (lan dau) ---
if (-not (Test-Path 'admin\mcgs-license-private.key')) {
    if ($Ci) { Fail 'CI thieu khoa rieng: workflow phai ghi secret MCGS_LICENSE_PRIVATE_KEY vao admin\mcgs-license-private.key truoc. Khong tu tao khoa moi tren CI (key da cap cho khach se khong khop).' }
    Write-Host 'Lan dau: tao cap khoa license rieng cho Amelia...'
    cargo build --release --bin mcgs-keygen
    if ($LASTEXITCODE -ne 0) { Fail 'Build keygen loi' }
    & 'target\release\mcgs-keygen.exe' init admin
    if ($LASTEXITCODE -ne 0) { Fail 'Tao khoa loi' }
}
if (Test-Path 'admin\license_public_key.txt') {
    Copy-Item 'admin\license_public_key.txt' 'src\license_public_key.txt' -Force
} else {
    cargo build --release --bin mcgs-keygen
    if ($LASTEXITCODE -ne 0) { Fail 'Build keygen loi' }
    $pub = & 'target\release\mcgs-keygen.exe' pubkey 'admin\mcgs-license-private.key'
    if ($LASTEXITCODE -ne 0 -or -not $pub) { Fail 'Suy khoa cong khai tu khoa rieng loi' }
    Set-Content 'src\license_public_key.txt' $pub.Trim() -NoNewline -Encoding ascii
    Write-Host 'Da suy khoa cong khai tu khoa rieng (CI).'
}

# --- Tai runtime portable (cache + kiem tra SHA-256) ---
New-Item -ItemType Directory -Force 'runtime-cache' | Out-Null

# Python 3.12.10 embeddable amd64 chinh thuc tu python.org.
# Hash lay tu file SPDX chinh thuc cua python.org.
$pyZip = 'runtime-cache\python-3.12.10-embed-amd64.zip'
$pyUrl = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'
if (-not (Test-Path $pyZip)) {
    Write-Host 'Tai Python embeddable 3.12.10 tu python.org...'
    Invoke-WebRequest $pyUrl -OutFile $pyZip
}
Write-Host 'Kiem tra SHA-256 Python theo SPDX cua python.org...'
$spdx = Invoke-RestMethod "$pyUrl.spdx.json"
$pyPkg = $spdx.packages | Where-Object { $_.downloadLocation -like '*embed-amd64.zip' } | Select-Object -First 1
$pyHash = $pyPkg.checksums[0].checksumValue.ToLower()
if ((Sha256 $pyZip) -ne $pyHash) { Remove-Item $pyZip -Force; Fail 'SHA-256 Python khong khop, da xoa file tai. Chay lai de tai lai.' }
Write-Host "Python OK ($pyHash)"

# Eclipse Temurin JRE 21 (LTS) Windows x64 tu Adoptium API chinh thuc.
$jreMeta = Invoke-RestMethod 'https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jre&os=windows&vendor=eclipse'
$jrePkg = $jreMeta[0].binary.package
$jreZip = "runtime-cache\$($jrePkg.name)"
$jreVersion = $jreMeta[0].version.semver
if (-not (Test-Path $jreZip)) {
    Write-Host "Tai Temurin JRE $jreVersion tu Adoptium..."
    Invoke-WebRequest $jrePkg.link -OutFile $jreZip
}
if ((Sha256 $jreZip) -ne $jrePkg.checksum.ToLower()) { Remove-Item $jreZip -Force; Fail 'SHA-256 Temurin JRE khong khop, da xoa file tai. Chay lai de tai lai.' }
Write-Host "Temurin JRE $jreVersion OK ($($jrePkg.checksum.ToLower()))"

# --- Bien dich assembler bang JDK cua Amelia (khach chi can JRE) ---
$javac = $null
if ($env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\javac.exe")) { $javac = "$env:JAVA_HOME\bin\javac.exe" }
elseif (Get-Command javac -ErrorAction SilentlyContinue) { $javac = (Get-Command javac).Source }
else {
    $cand = Get-ChildItem 'C:\Program Files\Eclipse Adoptium','C:\Program Files\Java' -Recurse -Filter javac.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cand) { $javac = $cand.FullName }
}
if (-not $javac) { Fail 'Khong tim thay javac. Cai JDK 17+ (chi may build can, khach khong can).' }
Write-Host "javac: $javac"

# --- Lap runtime-stage ---
$stage = 'runtime-stage'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force "$stage\python","$stage\jre","$stage\LICENSES" | Out-Null
Expand-Archive $pyZip -DestinationPath "$stage\python" -Force
$jreTmp = 'runtime-cache\jre-extract'
if (Test-Path $jreTmp) { Remove-Item $jreTmp -Recurse -Force }
Expand-Archive $jreZip -DestinationPath $jreTmp -Force
$jreRoot = Get-ChildItem $jreTmp -Directory | Select-Object -First 1
Copy-Item "$($jreRoot.FullName)\*" "$stage\jre" -Recurse -Force
# Bo phan khong can cho chay assembler: src.zip/debug khong co trong JRE;
# giu legal/ (license GPLv2+CE bat buoc kem theo).
# Assembler .class KHONG nam trong runtime.zip: build.rs ma hoa no vao
# core.pack cung loi Python, giai ma vao thu muc tam luc chay.
# Xoa class cu truoc khi bien dich: tranh dong goi class thua/thieu.
# javac sinh ca class noi bo tong hop McgsJetAssembler$1.class (switch
# enum); build.rs dong TOAN BO *.class vao core.pack. Thieu $ class la
# Fail ngay (v1.1.2 chi dong class chinh, verify sap NoClassDefFoundError).
if (Test-Path 'runtime\classes') { Remove-Item 'runtime\classes' -Recurse -Force }
New-Item -ItemType Directory -Force 'runtime\classes' | Out-Null
$jarCp = (Get-ChildItem 'core\jars\*.jar' | ForEach-Object FullName) -join ';'
& $javac --release 17 -encoding UTF-8 -cp $jarCp -d 'runtime\classes' 'core\McgsJetAssembler.java'
if ($LASTEXITCODE -ne 0) { Fail 'Bien dich McgsJetAssembler loi' }
$classFiles = Get-ChildItem 'runtime\classes\*.class'
if (-not ($classFiles | Where-Object Name -eq 'McgsJetAssembler.class')) { Fail 'Thieu McgsJetAssembler.class sau khi bien dich' }
if (-not ($classFiles | Where-Object Name -like 'McgsJetAssembler$*.class')) { Fail 'Thieu class noi bo McgsJetAssembler$*.class sau khi bien dich - exe se sap NoClassDefFoundError luc verify' }
Write-Host ("Assembler classes: " + (($classFiles | ForEach-Object Name) -join ', '))
if (Test-Path "$stage\python\LICENSE.txt") { Copy-Item "$stage\python\LICENSE.txt" "$stage\LICENSES\Python-LICENSE.txt" }
@{
    python = '3.12.10 embeddable amd64 (python.org, PSF License)'
    python_sha256 = $pyHash
    jre = "Eclipse Temurin $jreVersion JRE Windows x64 (Adoptium, GPLv2 with Classpath Exception)"
    jre_sha256 = $jrePkg.checksum.ToLower()
    assembler = 'McgsJetAssembler*.class (gom $1) bien dich --release 17, ma hoa trong core.pack'
} | ConvertTo-Json | Set-Content "$stage\runtime.json" -Encoding UTF8

# --- Nen runtime.zip (duong dan forward-slash cho extractor trong exe) ---
New-Item -ItemType Directory -Force 'runtime' | Out-Null
if (Test-Path 'runtime\runtime.zip') { Remove-Item 'runtime\runtime.zip' -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipPath = Join-Path $PSScriptRoot 'runtime\runtime.zip'
$zip = [System.IO.Compression.ZipFile]::Open($zipPath, 'Create')
try {
    $stageFull = (Resolve-Path $stage).Path
    Get-ChildItem $stage -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($stageFull.Length + 1).Replace('\','/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $rel, 'Optimal') | Out-Null
    }
} finally { $zip.Dispose() }
$rtSize = [math]::Round((Get-Item 'runtime\runtime.zip').Length / 1MB, 1)
Write-Host "runtime.zip: $rtSize MB"

# --- Build exe (nhung runtime.zip qua build.rs) ---
cargo build --release --bin mcgs-recovery-tool --bin mcgs-keygen
if ($LASTEXITCODE -ne 0) { Fail 'Cargo build loi' }
New-Item -ItemType Directory -Force 'dist\khach','dist\admin' | Out-Null
Copy-Item 'target\release\mcgs-recovery-tool.exe' 'dist\khach\MCGS-Recovery-Tool.exe' -Force
Copy-Item 'target\release\mcgs-keygen.exe' 'dist\admin\mcgs-keygen.exe' -Force
Copy-Item 'admin\mcgs-license-private.key' 'dist\admin\mcgs-license-private.key' -Force
$exeSize = [math]::Round((Get-Item 'dist\khach\MCGS-Recovery-Tool.exe').Length / 1MB, 1)
Write-Host ''
Write-Host "XONG: dist\khach\MCGS-Recovery-Tool.exe ($exeSize MB, 1 file duy nhat)"
Write-Host 'Gui khach file exe do. Khach KHONG can cai Python/JDK, bam la chay.'
Write-Host 'Giu rieng dist\admin\ (keygen + khoa rieng, TUYET DOI khong gui khach).'
$exeHash = Sha256 'dist\khach\MCGS-Recovery-Tool.exe'
Write-Host "SHA-256 exe (dan vao manifest cap nhat): $exeHash"
$ver = (Select-String -Path 'Cargo.toml' -Pattern '^version = "([^"]+)"').Matches[0].Groups[1].Value
@{ version = $ver; url = "https://github.com/bapp234/mcgs-recovery-tool-releases/releases/download/v$ver/MCGS-Recovery-Tool.exe"; sha256 = $exeHash; notes = '' } |
    ConvertTo-Json | Set-Content 'dist\khach\update.json' -Encoding UTF8
Write-Host 'Da tao dist\khach\update.json: tao GitHub Release o repo mcgs-recovery-tool-releases, dinh kem exe, roi commit update.json len nhanh main cua repo do (xem README-FINAL.md).'
if (-not $Ci) { Read-Host 'Nhan Enter de dong' }
