#==============================================================
#  crack-gpu.ps1 ? Windows GPU crack (AMD + NVIDIA), mode 500
#  Runs hashcat 6.2.6 (auto-downloads if missing), attacks both
#  real WMC181 root hashes with 7-char+ masks.
#  Usage:  powershell -ExecutionPolicy Bypass -File crack-gpu.ps1
#==============================================================
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$HASH1 = '$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B.'
$HASH2 = '$1$3C/i/pt4$0BuAGP61nFdfgYMN93n5p.'
$POT   = Join-Path $env:TEMP 'wmc181_md5crypt.pot'
$POT2  = Join-Path $env:TEMP 'wmc181_md5crypt2.pot'
$VER   = '6.2.6'

Write-Host '============================================================'
Write-Host ' WMC181 md5crypt ($1$) GPU cracker  ?  AMD + NVIDIA'
Write-Host '============================================================'
""

# ---- 1. locate hashcat -------------------------------------------------
$hc = Get-Command hashcat -ErrorAction SilentlyContinue
if ($hc) { $HCEXE = $hc.Source }
elseif (Test-Path (Join-Path $root 'hashcat.exe'))       { $HCEXE = Join-Path $root 'hashcat.exe' }
elseif (Test-Path (Join-Path $root 'hashcat\hashcat.exe')){ $HCEXE = Join-Path $root 'hashcat\hashcat.exe' }
else {
  Write-Host '[!] hashcat not found. Downloading hashcat 6.2.6 (7z)...'
  $tmp7z = Join-Path $env:TEMP "hashcat-$VER.7z"
  $dest  = Join-Path $env:TEMP 'hashcat-win'
  try {
    Invoke-WebRequest -Uri "https://github.com/hashcat/hashcat/releases/download/v$VER/hashcat-$VER.7z" -OutFile $tmp7z -UseBasicParsing
  } catch { Write-Host "[!] download failed: $($_.Exception.Message)"; exit 1 }
  $sevenzip = @('C:\Program Files\7-Zip\7z.exe','C:\Program Files (x86)\7-Zip\7z.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $sevenzip) {
    Write-Host '[X] 7-Zip needed to extract hashcat. Install it, or put hashcat.exe in this folder.'
    Write-Host "    download saved at: $tmp7z"; exit 1
  }
  & $sevenzip x "-o$dest" $tmp7z -y | Out-Null
  $HCEXE = Get-ChildItem -Path $dest -Recurse -Filter hashcat.exe | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $HCEXE) { Write-Host '[X] hashcat not found after install.'; exit 1 }
Write-Host "[*] hashcat: $HCEXE"
& $HCEXE --version

# ---- 2. devices ---------------------------------------------------------
Write-Host "`n[*] devices:"
& $HCEXE -I 2>$null | Select-String -Pattern 'Device #|NVIDIA|AMD|Radeon|OpenCL|CUDA' | ForEach-Object { $_.Line }

# ---- 3. benchmark + attacks --------------------------------------------
Write-Host "`n[*] benchmark mode 500:"
& $HCEXE -m 500 -b 2>$null | Select-String -Pattern 'H/s|Hash mode' | ForEach-Object { $_.Line }

function Invoke-Attack([string]$hash, [string]$pot) {
  $masks = @(
    '?l?l?l?l?l?l?l',      # 7L   ~8.0e9
    '?l?l?l?l?l?l?d',      # 6L1D ~3.1e9
    '?l?l?l?l?l?l?l?l',    # 8L   ~2.1e11
    '?l?l?l?l?l?l?d?d',    # 6L2D ~3.1e10
    '?l?l?l?l?l?l?l?d'     # 7L1D ~8.0e10
  )
  foreach ($m in $masks) {
    Write-Host "`n== mask: $m =="
    & $HCEXE -m 500 -a 3 $hash $m --potfile-path $pot --status --status-timer=30 -w 3
    if (Test-Path $pot) {
      foreach ($line in Get-Content $pot) {
        $plain = $line.Substring($line.IndexOf(':') + 1)
        if ($line.StartsWith($hash)) {
          Write-Host "`n`n  ************************************"
          Write-Host "  *** FOUND !!!  $plain"
          Write-Host "  ************************************"
          return $true
        }
      }
    }
  }
  # CMCC vendor charset (?1 = lowercase+digits; patterns k6d3npxa/a4c7m7q2)
  $c21 = 'abcdefghijklmnopqrstuvwxyz0123456789'
  $cmcc_masks = @(
    '?1?1?1?1?1?1?1',      # 7 L+D    ~5.0e10
    '?1?1?1?1?1?1?1?1',    # 8 L+D    ~2.8e12
    '?l?d?l?d?l?l?l?l',    # k6d3npxa shape
    '?l?d?l?d?l?d?l?d'     # a4c7m7q2 shape
  )
  foreach ($m in $cmcc_masks) {
    Write-Host "`n== CMCC mask: $m (-1 lowercase+digits) =="
    & $HCEXE -m 500 -a 3 $hash $m '-1' $c21 --potfile-path $pot --status --status-timer=30 -w 3
    if (Test-Path $pot) {
      foreach ($line in Get-Content $pot) {
        $plain = $line.Substring($line.IndexOf(':') + 1)
        if ($line.StartsWith($hash)) {
          Write-Host "`n`n  ************************************"
          Write-Host "  *** FOUND !!!  $plain"
          Write-Host "  ************************************"
          return $true
        }
      }
    }
  }
  return $false
}

Write-Host "`n[*] target hash #1 (router LIVE): $HASH1"
if (Invoke-Attack $HASH1 $POT) { exit 0 }

Write-Host "`n[*] hash #1 no hit in tried masks. Trying hash #2 (20210511)..."
if (Invoke-Attack $HASH2 $POT2) { exit 0 }

Write-Host "`n[*] potfiles: $POT / $POT2"
Write-Host 'ALL-DONE-NO-HIT'
exit 2
