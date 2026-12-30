@echo off
setlocal
cd /d "%~dp0"
if not exist admin\license-admin-secret.txt (
  echo Khong tim thay file admin\license-admin-secret.txt
  echo Hay chay lenh cau hinh secret cho Cloudflare Worker truoc.
  pause
  exit /b 1
)
set /p ADMIN_SECRET=<admin\license-admin-secret.txt
set /p NOTE=Ten / ghi chu khach hang (vd Anh DT): 
set /p DAYS=So ngay su dung [Enter = 365 (1 nam), 0 = vinh vien]: 
if "%DAYS%"=="" set DAYS=365
set /p MAXDEV=So may dung cung luc [Enter = 3, 0 = khong gioi han]: 
if "%MAXDEV%"=="" set MAXDEV=3

powershell -NoProfile -Command "$sec = (Get-Content 'admin\license-admin-secret.txt' -Raw).Trim(); $body = @{ days = [int]'%DAYS%'; max_devices = [int]'%MAXDEV%'; note = '%NOTE%' } | ConvertTo-Json -Compress; $res = Invoke-RestMethod -Method Post -Uri 'https://mcgs-license.hoangsang998.workers.dev/admin/create' -Headers @{ Authorization = ('Bearer ' + $sec) } -ContentType 'application/json' -Body $body; if ($res.ok) { $res.key | Set-Clipboard; Write-Host ''; Write-Host ('[OK] Ma ban quyen moi: ' + $res.key) -ForegroundColor Green; Write-Host ('Thoi han: ' + $res.days + ' ngay | So may: ' + $res.max_devices + ' | Khach: ' + $res.note); Write-Host 'Da tu dong COPY ma vao Clipboard! Dan truc tiep Zalo gui khach la xong.' } else { Write-Host 'Tao key that bai!' -ForegroundColor Red }"
echo.
pause
