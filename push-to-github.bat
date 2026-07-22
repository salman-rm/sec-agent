@echo off
echo ============================================
echo   Push sec-agent and sec-platform to GitHub
echo ============================================
echo.

:: Add common git locations to PATH
set "GIT_PATHS=C:\Program Files\Git\cmd;C:\Program Files (x86)\Git\cmd;%LOCALAPPDATA%\Programs\Git\cmd;%LOCALAPPDATA%\GitHubDesktop\app-3.4.3\resources\app\git\cmd;%LOCALAPPDATA%\GitHubDesktop\app-3.4.6\resources\app\git\cmd"
set "PATH=%PATH%;%GIT_PATHS%"

:: Check git is available
where git >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Git not found! Install git from https://git-scm.com
    pause
    exit /b 1
)

echo [git found] %where git%
echo.

:: ---- sec-agent ----
echo [1/2] Setting up sec-agent...
cd /d "%USERPROFILE%\OneDrive\Desktop\sec-agent"
git init
git add .
git commit -m "Initial commit: sec-agent v2.1.0" 2>nul || echo (already committed)
git branch -M main
git remote remove origin 2>nul
git remote add origin https://github.com/Salman-rm/sec-agent.git
git push -u origin main

echo.
echo [2/2] Setting up sec-platform...
cd /d "%USERPROFILE%\OneDrive\Desktop\sec-platform"
git add .
git commit -m "Initial commit: sec-platform SOC dashboard" 2>nul || echo (already committed)
git branch -M main
git remote remove origin 2>nul
git remote add origin https://github.com/Salman-rm/sec-platform.git
git push -u origin main

echo.
echo ============================================
echo   Done! Both repos pushed to GitHub.
echo   github.com/Salman-rm/sec-agent
echo   github.com/Salman-rm/sec-platform
echo ============================================
pause
