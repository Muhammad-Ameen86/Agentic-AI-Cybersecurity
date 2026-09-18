# ── THE SENTINEL STARTUP SCRIPT ──

# 1. Kill any existing python/uvicorn processes cleanly
Write-Host "🔄 Stopping any existing Sentinel processes..." -ForegroundColor Gray
Get-Process -Name "python" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host "🚀 Starting Backend on http://localhost:8000..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "& ./venv/Scripts/python.exe -m uvicorn Backend.app.main:app --reload --host 127.0.0.1 --port 8000"

# 2. Wait a moment for Backend to initialize
Start-Sleep -Seconds 3

# 3. Start Frontend in a new window
Write-Host "🌐 Starting Frontend on http://localhost:5500..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd Frontend; python -m http.server 5500"

# 4. Open the login page
Write-Host "🖥️  Opening Sentinel Dashboard..." -ForegroundColor Yellow
Start-Sleep -Seconds 2
Start-Process "http://localhost:5500/dashboard.html"

Write-Host "✅ All systems initiated." -ForegroundColor White
