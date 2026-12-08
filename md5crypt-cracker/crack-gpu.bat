@echo off
REM ============================================================
REM  crack-gpu.bat - Windows one-shot GPU crack (AMD + NVIDIA)
REM  hashcat mode 500 (md5crypt), both real WMC181 root hashes.
REM  Supports: NVIDIA (CUDA/OpenCL) and AMD (OpenCL) via hashcat.
REM  Clone / extract -> double-click or:  crack-gpu.bat
REM ============================================================
setlocal EnableExtensions
cd /d "%~dp0"
set "POT=%TEMP%\wmc181_md5crypt.pot"
set "HASHLIST=hashlist.txt"
set "HASH1=$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B."

echo.
echo ============================================================
echo  WMC181 md5crypt GPU cracker (Windows, AMD + NVIDIA)
echo ============================================================
echo.

REM --- 1. hashcat present? -------------------------------------------------
set "HC="
where hashcat >nul 2>nul && set "HC=hashcat"
if not defined HC if exist "%~dp0hashcat.exe" set "HC=%~dp0hashcat.exe"
if not defined HC if exist "%~dp0hashcat\hashcat.exe" set "HC=%~dp0hashcat\hashcat.exe"
if not defined HC if exist "C:\hashcat\hashcat.exe" set "HC=C:\hashcat\hashcat.exe"

if not defined HC (
  echo [!] hashcat not found. Downloading (Windows x64, automatically)...
  powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ProgressPreference='SilentlyContinue';" ^
    "$v='6.2.6';" ^
    "$u='https://github.com/hashcat/hashcat/releases/download/v'+$v+'/hashcat-'+$v+'.7z';" ^
    "$d='%TEMP%\\hashcat'; New-Item -ItemType Directory -Force -Path $d | Out-Null;" ^
    "Invoke-WebRequest -Uri $u -OutFile ('%TEMP%\\hashcat.7z');" ^
    "$src=('C:\\Program Files\\7-Zip\\7z.exe');" ^
    "if(Test-Path $src){ & $src x '-o%TEMP%\\hashcat' ('%TEMP%\\hashcat.7z') -y } else { Write-Host '7-Zip not found, please install 7-Zip and re-run. Extracted download at %TEMP%\\hashcat.7z' }"
  for /f "delims=" %%i in ('dir /b /s "%TEMP%\hashcat\hashcat.exe" 2^>nul') do set "HC=%%i"
)

if not defined HC (
  echo [!] hashcat still not found.
  echo     Options:
  echo       - 7-Zip:  https://www.7-zip.org/
  echo       - hashcat:https://hashcat.net/hashcat/   then put hashcat.exe in this folder
  echo       - or run: choco install hashcat / scoop install hashcat / winget install hashcat
  pause
  exit /b 1
)
echo [*] using hashcat: %HC%
"%HC%" --version

REM --- 2. show usable OpenCL/CUDA devices -------------------------------
echo.
echo [*] devices:
"%HC%" -I 2>nul | findstr /i "Device OpenCL CUDA NVIDIA AMD Radeon"
"%HC%" -I 2>nul | findstr /i /c:"Device #"

echo.
echo [*] target hash #1 (router LIVE): %HASH1%
echo [*] note: 6x lowercase already exhausted on CPU - starting at 7 chars.

REM --- 3. attacks ---------------------------------------------------------
REM hashcat auto-uses best OpenCL device (NVIDIA + AMD both supported).
for %%M in (
  "?l?l?l?l?l?l?l"
  "?l?l?l?l?l?l?d"
  "?l?l?l?l?l?l?l?l"
  "?l?l?l?l?l?l?d?d"
  "?l?l?l?l?l?l?l?d"
) do (
  echo.
  echo == mask: %%~M ==
  "%HC%" -m 500 -a 3 "%HASH1%" "%%~M" --potfile-path "%POT%" --status --status-timer=30 -w 3
  if exist "%POT%" for /f "usebackq tokens=1,* delims=:" %%a in ("%POT%") do (
    if "%%a" == "%HASH1%" (
      echo.
      echo ****************************************
      echo  *** FOUND !!! : %%b
      echo ****************************************
      pause
      exit /b 0
    )
  )
)

REM --- 3b. CMCC vendor charset (?1 = lowercase+digits) ---------------------
set "C21=abcdefghijklmnopqrstuvwxyz0123456789"
for %%M in (
  "?1?1?1?1?1?1?1"
  "?1?1?1?1?1?1?1?1"
  "?l?d?l?d?l?l?l?l"
  "?l?d?l?d?l?d?l?d"
) do (
  echo.
  echo == CMCC mask: %%~M  (charset -1 lowercase+digits) ==
  "%HC%" -m 500 -a 3 "%HASH1%" "%%~M" -1 "%C21%" --potfile-path "%POT%" --status --status-timer=30 -w 3
  if exist "%POT%" for /f "usebackq tokens=1,* delims=:" %%a in ("%POT%") do (
    if "%%a" == "%HASH1%" (
      echo.
      echo ****************************************
      echo  *** FOUND !!! : %%b
      echo ****************************************
      pause
      exit /b 0
    )
  )
)

echo.
echo [*] no hit for hash #1 in tried masks - optionally try hash #2 (20210511).
echo     potfile: %POT%
echo ALL-DONE-NO-HIT
pause
exit /b 2
