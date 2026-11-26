@echo off
setlocal EnableExtensions
title DSH Link - Stop Services

echo Stopping DSH Link and DSH Web...
powershell -NoProfile -Command "$ports=3080,3082;$ids=@();foreach($p in $ports){$c=Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue;if($c){foreach($x in $c){$ids+=$x.OwningProcess}}};$ids=@($ids|Sort-Object -Unique);foreach($id in $ids){try{Stop-Process -Id $id -Force -ErrorAction Stop;Write-Host ('  stopped '+$id)}catch{Write-Host ('  failed '+$id)}};Get-CimInstance Win32_Process|Where-Object{$_.Name -like '*cloudflared*' -and ($_.CommandLine -match '--url\s+http://127\.0\.0\.1:3082' -or $_.CommandLine -match 'dsh-link.*cloudflared')}|ForEach-Object{try{Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop}catch{}};if($ids.Count -eq 0){Write-Host '  no running service'}"
echo.
echo Done.
ping -n 2 127.0.0.1 >nul
