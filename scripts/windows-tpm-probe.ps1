# windows-tpm-probe.ps1 [-Pqvolt <pqvolt.exe>] [-Module <wolfpkcs11-tpm-*.dll>] [-Report <file>]
#
# rc2 item 27 D: does this Windows machine (a hosted runner: windows-latest,
# windows-11-arm) expose a TPM 2.0 that our module can use through TBS?
# Records, never fails on "no TPM":
#   - Get-Tpm, Win32_Tpm (root/cimv2/Security/MicrosoftTpm), the tbs service,
#     tpmtool getdeviceinformation, tbs.dll present
#   - our module: `pqvolt pkcs11 list --pkcs11-module <dll>` in a throwaway
#     NVOLT_CONFIG + WOLFPKCS11_TOKEN_PATH (never a real store)
# Writes the whole output to -Report (default tpm-probe.txt) and, on GitHub
# Actions, tpm=true|false to $GITHUB_OUTPUT (true only when our module listed
# the wolfPKCS11 token, i.e. C_Initialize worked on this TPM) and a summary
# to $GITHUB_STEP_SUMMARY. Exit code is always 0 unless the script itself is
# broken.
param(
  [string]$Pqvolt = "",
  [string]$Module = "",
  [string]$Report = "tpm-probe.txt"
)
$ErrorActionPreference = "Continue"
$lines = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $lines.Add($s); Write-Host $s }
function Section([string]$title, [scriptblock]$body) {
  Say ""
  Say "### $title"
  try {
    $out = & $body 2>&1 | Out-String -Width 200
    foreach ($l in ($out -split "`r?`n")) { if ($l.Trim() -ne "") { Say "    $l" } }
  } catch {
    Say "    ERROR: $($_.Exception.Message)"
  }
}

Say "TPM probe on $env:COMPUTERNAME ($env:PROCESSOR_ARCHITECTURE), $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
Say "runner: $env:RUNNER_NAME $env:ImageOS $env:ImageVersion"

$osPresent = $false
Section "Get-Tpm" {
  $t = Get-Tpm -ErrorAction Stop
  $script:osPresent = [bool]($t.TpmPresent -and $t.TpmReady)
  $t | Format-List *
}
Section "Win32_Tpm" {
  Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop | Format-List *
}
Section "tbs service" { Get-Service tbs -ErrorAction Stop | Format-List Name, Status, StartType }
Section "tbs.dll" { Get-Item "$env:WINDIR\System32\tbs.dll" -ErrorAction Stop | Format-List FullName, Length }
Section "tpmtool getdeviceinformation" { tpmtool getdeviceinformation }

$moduleOutcome = "not run (no pqvolt or module given)"
$tpm = $false
if ($Pqvolt -ne "" -and $Module -ne "" -and (Test-Path $Pqvolt) -and (Test-Path $Module)) {
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("pqprobe-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
  New-Item -ItemType Directory -Force -Path "$tmp\home", "$tmp\tok" | Out-Null
  Get-ChildItem Env: | Where-Object Name -match '^(PQVOLT|NVOLT|WOLFPKCS11)_' | ForEach-Object { Remove-Item "Env:$($_.Name)" }
  $env:NVOLT_CONFIG = "$tmp\home\.nvolt"
  $env:WOLFPKCS11_TOKEN_PATH = "$tmp\tok"
  $env:NO_COLOR = "1"
  Section "pqvolt pkcs11 list --pkcs11-module $(Split-Path -Leaf $Module)" {
    & $Pqvolt pkcs11 list --pkcs11-module (Resolve-Path $Module).Path
    "exit code: $LASTEXITCODE"
  }
  $out = ($lines | Select-Object -Last 30) -join "`n"
  if ($out -match 'C_Initialize: (CKR_[A-Z_]+)') {
    $moduleOutcome = "module loaded, no usable TPM ($($Matches[0]))"
  } elseif ($out -match 'wolfPKCS11' -and $out -notmatch 'Could not list' -and $out -match 'exit code: 0') {
    $moduleOutcome = "module loaded, TPM token listed"
    $tpm = $true
  } else {
    $moduleOutcome = "module did not load cleanly (see the output above)"
  }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Say ""
Say "RESULT: Get-Tpm present+ready=$osPresent; module: $moduleOutcome; tpm=$($tpm.ToString().ToLower())"
$lines | Set-Content -Encoding utf8 $Report
if ($env:GITHUB_OUTPUT) { "tpm=$($tpm.ToString().ToLower())" | Out-File -Append -Encoding utf8 $env:GITHUB_OUTPUT }
if ($env:GITHUB_STEP_SUMMARY) {
  @(
    "### Windows TPM probe ($env:PROCESSOR_ARCHITECTURE, $env:ImageOS)",
    "",
    "- Get-Tpm present and ready: **$osPresent**",
    "- our module: **$moduleOutcome**",
    "- TPM suite: **$(if ($tpm) { 'runs' } else { 'skipped (stays a manual PC test)' })**",
    ""
  ) | Out-File -Append -Encoding utf8 $env:GITHUB_STEP_SUMMARY
}
exit 0
