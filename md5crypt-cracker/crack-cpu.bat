@echo off
REM ============================================================
REM  crack-cpu.bat - Windows CPU fallback (no GPU needed)
REM  Uses brute_md5crypt2.py native-C backend (auto:
REM  gcc/mingw -> .dll, else pure-Python). Good for short masks.
REM ============================================================
setlocal EnableExtensions
cd /d "%~dp0"
set "HASH=$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B."
set "JOBS=%NUMBER_OF_PROCESSORS%"

echo.
echo == WMC181 md5crypt CPU cracker (Windows) ==
python brute_md5crypt2.py --selftest || exit /b 1

echo.
echo == wordlist (if present) ==
for %%W in (rockyou.txt wordlists\rockyou.txt %USERPROFILE%\Downloads\rockyou.txt) do (
  if exist "%%~W" python brute_md5crypt2.py --hash "%HASH%" -w "%%~W" -j "%JOBS%" && goto FOUND
)

echo.
echo == masks (short, cheap) ==
for %%M in ("?d?d?d?d?d?d" "?l?l?l?l?l?l" "?l?l?l?l?l?d" "?l?l?l?l?l?l?d") do (
  echo -- %%M
  python brute_md5crypt2.py --hash "%HASH%" -m "%%~M" -j "%JOBS%" && goto FOUND
)

echo.
echo == CMCC charset masks (?1 = lowercase+digits, k6d3npxa/a4c7m7q2 shape) ==
for %%M in ("?1?1?1?1?1?1?1" "?l?d?l?d?l?l?l?l" "?l?d?l?d?l?d?l?d") do (
  echo -- %%M
  python brute_md5crypt2.py --hash "%HASH%" -m "%%~M" --chars1 abcdefghijklmnopqrstuvwxyz0123456789 -j "%JOBS%" && goto FOUND
)

echo ALL-DONE-NO-HIT (CPU). 7+ char spaces need GPU: run crack-gpu.bat
exit /b 2

:FOUND
echo.
echo *** FOUND !!! ***
pause
exit /b 0
