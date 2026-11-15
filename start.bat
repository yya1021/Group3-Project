@echo off

chcp 65001 >nul
cd /d %~dp0

where node >nul 2>nul || (echo [错误] 未安装 Node.js，请先安装 Node.js 18+ & pause & exit /b 1)

if not exist node_modules (
  call npm install || (echo npm install 失败 & pause & exit /b 1)
)

start "后端-3000" cmd /k "node server\src\server.js"

start "前端-5173" cmd /k "node node_modules\vite\bin\vite.js client"

timeout /t 3 >nul
start http://localhost:5173

pause
