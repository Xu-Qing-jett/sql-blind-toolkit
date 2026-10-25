@echo off
setlocal

rem Keep python output UTF-8 even when it is redirected or piped,
rem otherwise Chinese text turns into mojibake or raises UnicodeEncodeError.
set "PYTHONIOENCODING=utf-8"
set "PYTHONUTF8=1"
cd /d "%~dp0"

echo ============================================================
echo   STEP 1 - AUTO DIAGNOSIS
echo ============================================================
echo.

where python >nul 2>&1
if errorlevel 1 goto nopython
if not exist "diag.py" goto nofiles

set "TARGET_URL=%~1"
set "BASEVAL=%~2"
if not "%TARGET_URL%"=="" goto haveinput

echo Paste the target URL. Put * where the injection goes.
echo   example: http://site/login?username=111*^&password=111
echo   tip: you can also drag a URL here, or pass it as an argument.
echo.
set /p TARGET_URL="URL: "

echo.
echo Your original value - the username or id you typed.
set /p BASEVAL="VALUE: "

:haveinput
if "%TARGET_URL%"=="" set TARGET_URL=http://target/login?username=111*^&password=111
if "%BASEVAL%"=="" set BASEVAL=111

rem Switch the console to UTF-8 only AFTER all input is read.
rem chcp 65001 before set /p makes set /p return empty on redirected stdin.
chcp 65001 >nul 2>&1

echo.
echo URL   : %TARGET_URL%
echo VALUE : %BASEVAL%
echo ------------------------------------------------------------
python diag.py --url "%TARGET_URL%" --base "%BASEVAL%"
set RC=%errorlevel%
echo ------------------------------------------------------------
echo.

if "%RC%"=="0" goto found
echo [!] Nothing worked. Do NOT start extracting yet - you would only get garbage.
echo     Work through the checklist printed above, then read SQLi_Guide.md
echo     chapter 2 (troubleshooting) and chapter 3 (login form cases).
echo.
pause
exit /b %RC%

:found
echo [OK] A working shape was found.
echo      Copy the STEP 2 command block above, or just run 2_extract.bat
echo.
pause
exit /b 0

:nopython
echo [x] python not found.
echo     Install Python 3.6 or newer and tick "Add python.exe to PATH".
echo.
pause
exit /b 1

:nofiles
echo [x] diag.py is missing. Keep all files of this folder together.
echo     Current folder: %cd%
echo.
pause
exit /b 1
