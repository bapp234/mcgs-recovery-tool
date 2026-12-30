@echo off
setlocal
cd /d "%~dp0"
set /p MACHINE=Nhap ma may hoac ma USB (vd 6AC86-... hoac USB-...): 
set KEYFILE=
if exist admin\mcgs-license-private.key set KEYFILE=admin\mcgs-license-private.key
if "%KEYFILE%"=="" if exist dist\admin\mcgs-license-private.key set KEYFILE=dist\admin\mcgs-license-private.key
if "%KEYFILE%"=="" (
  echo Khong tim thay file admin\mcgs-license-private.key
  pause
  exit /b 1
)

set KEYGEN=
if exist dist\admin\mcgs-keygen.exe set KEYGEN=dist\admin\mcgs-keygen.exe
if "%KEYGEN%"=="" if exist target\debug\mcgs-keygen.exe set KEYGEN=target\debug\mcgs-keygen.exe

if not "%KEYGEN%"=="" (
  for /f "usebackq delims=" %%K in (`""%KEYGEN%" issue "%KEYFILE%" "%MACHINE%""`) do set ISSUED=%%K
) else (
  for /f "usebackq delims=" %%K in (`cargo run --quiet --bin mcgs-keygen -- issue "%KEYFILE%" "%MACHINE%"`) do set ISSUED=%%K
)

if "%ISSUED%"=="" (
  echo Cap key that bai.
  pause
  exit /b 1
)

echo %ISSUED%> mcgs-license.key
echo|set /p="%ISSUED%"| clip
echo.
echo %ISSUED%
echo.
echo [OK] Da tu dong COPY key vao Clipboard va luu file: mcgs-license.key
echo Gui file mcgs-license.key (hoac dan truc tiep) cho khach la xong!
pause
