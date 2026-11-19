@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Current dir: %~dp0

where node >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: node not found
    pause
    goto end
)

if not exist "server\src\server.js" (
    echo ERROR: server\src\server.js missing
    pause
    goto end
)

:: install root dependencies
if not exist "node_modules" (
    echo Install root dependencies...
    call npm install
    if %errorlevel% neq 0 (
        echo ERROR: root npm install failed
        pause
        goto end
    )
)

:: install client dependencies
if not exist "client\node_modules" (
    echo Install client dependencies...
    cd client
    call npm install
    if %errorlevel% neq 0 (
        echo ERROR: client npm install failed
        pause
        goto end
    )
    cd ..
)

echo Start backend server
start "backend" cmd /k "node server\src\server.js"

echo Start vite dev server
start "frontend" cmd /k "cd client && npx vite"

timeout /t 3 >nul
start http://localhost:5173

:end
echo Finished
pause >nul
