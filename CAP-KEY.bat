@echo off
setlocal
cd /d "%~dp0"
set /p MACHINE=Nhap ma may khach gui: 
if exist dist\admin\mcgs-keygen.exe (
  dist\admin\mcgs-keygen.exe issue dist\admin\mcgs-license-private.key "%MACHINE%"
) else (
  echo Chua build. Chay BUILD-EXE.bat truoc.
)
echo.
echo Copy dong key MCGS1... gui khach dan vao o Kich hoat.
pause
