# install_test.ps1 holds scripts/install/install.ps1 to what the one line
# promises, on Windows, with the script run by Windows PowerShell through
# Invoke-Expression as `irm ... | iex` runs it, against a folder that stands
# in for a release: the command line built here for this machine, named as a
# release names it, and a SHA256SUMS over it.
#
#   - it installs cloudarq.exe into CLOUDARQ_INSTALL_DIR, runs it, says the
#     release's version, written into the script as make release does, and
#     puts the folder on the user's PATH once, however often it runs;
#   - the user's PATH stays a value Windows expands (REG_EXPAND_SZ), and an
#     entry written with %USERPROFILE% in it stays written so, as Windows'
#     own entry for winget and the Store's commands is;
#   - a binary whose SHA-256 is not the one SHA256SUMS names stops it with
#     an error that says so and an exit code that is not 0, and nothing is
#     installed;
#   - so does a SHA256SUMS that names no binary for this machine, and one
#     that names it twice;
#   - an older cloudarq in a folder before the install folder on the PATH
#     a new window reads is named, since it is the one that runs;
#   - an address that is not https is refused before anything is fetched;
#   - -Uninstall, run as its one line runs it, through [scriptblock]::Create,
#     removes cloudarq.exe and its folder and takes that folder off the
#     user's PATH, which stays a value Windows expands; a folder that holds
#     other files stays, and stays on the PATH; a folder that was there
#     before the install stays, and a PATH entry the install did not add
#     stays on the PATH.
#
# It puts the user's PATH back as it found it, value and kind.
#
# usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install/install_test.ps1

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '..\..')).Path
$version = 'v0.99.0' # a version no release carries
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('install_test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null

$arch = (& go env GOARCH).Trim()
$file = "cloudarq_windows_$arch.exe"
$template = Get-Content -Raw -LiteralPath (Join-Path $here 'install.ps1')
$marks = ([regex]::Matches($template, '@VERSION@')).Count
if ($marks -ne 1) { throw "install_test: install.ps1 holds the mark @VERSION@ $marks times, not once" }
$rendered = Join-Path $tmp 'install.ps1'
[System.IO.File]::WriteAllText($rendered, $template.Replace('@VERSION@', $version))

function New-Release($name, $sums) {
  $dir = Join-Path $tmp $name
  New-Item -ItemType Directory -Path $dir | Out-Null
  Copy-Item -LiteralPath $binary -Destination (Join-Path $dir $file)
  [System.IO.File]::WriteAllText((Join-Path $dir 'SHA256SUMS'), $sums)
  $dir
}

$env:CGO_ENABLED = '0'
$env:GOWORK = 'off'
$binary = Join-Path $tmp 'built.exe'
Push-Location $root
try { & go build -trimpath -o $binary ./cmd/cloudarq; if ($LASTEXITCODE -ne 0) { throw 'install_test: could not build the command line' } }
finally { Pop-Location }
$sum = (Get-FileHash -Algorithm SHA256 -LiteralPath $binary).Hash.ToLowerInvariant()
# The line the binary itself prints for version. The script's own first
# line also starts "cloudarq ", so only this exact line shows the installed
# binary ran.
$says = "$(& $binary version)".Trim()
if ($LASTEXITCODE -ne 0 -or -not $says) { throw 'install_test: the built command line did not run' }
$release = New-Release 'release' "$sum  $file`n"
$tampered = New-Release 'tampered' (('0' * 64) + "  $file`n")
$unnamed = New-Release 'unnamed' (('0' * 64) + "  cloudarq_windows_mips.exe`n")
# The right sum last: a script that kept the last line would install.
$twice = New-Release 'twice' ((('0' * 64) + "  $file`n") + "$sum  $file`n")

$environment = Get-Item -LiteralPath 'HKCU:\Environment'
$hadUserPath = $environment.GetValueNames() -contains 'Path'
if ($hadUserPath) {
  $savedUserPath = $environment.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  $savedKind = $environment.GetValueKind('Path')
}
# An entry as Windows writes its own, which only expansion makes a folder.
$probe = '%USERPROFILE%\cloudarq-install-test-probe'
$start = $probe
if ($hadUserPath -and $savedUserPath) { $start = "$probe;$savedUserPath" }
Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value $start -Type ExpandString
$cases = 0
$wrong = 0

# Install runs the script in a fresh Windows PowerShell, as irm | iex does,
# and returns its exit code and everything it wrote.
function Install($base, $dir, [switch]$Uninstall) {
  $env:CLOUDARQ_DOWNLOAD_BASE = $base
  $env:CLOUDARQ_INSTALL_DIR = $dir
  # The child's errors come back as text; Windows PowerShell would raise its
  # standard error, redirected, as an error of this script under Stop.
  $ErrorActionPreference = 'Continue'
  # An error is written as its message alone: Windows PowerShell wraps the
  # error it prints at the console's width, in the middle of words. It
  # exits 1, as an error irm | iex does not catch makes it.
  $command = "try { Get-Content -Raw -LiteralPath '$rendered' | Invoke-Expression } catch { [Console]::Error.WriteLine(`$_.Exception.Message); exit 1 }"
  # The uninstall line: the script made a script block, given -Uninstall.
  if ($Uninstall) { $command = "try { & ([scriptblock]::Create((Get-Content -Raw -LiteralPath '$rendered'))) -Uninstall } catch { [Console]::Error.WriteLine(`$_.Exception.Message); exit 1 }" }
  # Each line as the child wrote it: Out-String would format a line of its
  # standard error as an error record, wrapped at the console's width.
  $out = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $command 2>&1 | ForEach-Object { "$_" }) -join "`n"
  @{ Code = $LASTEXITCODE; Out = $out }
}

function Report($name, $result, [string[]]$problems) {
  $script:cases++
  if ($problems.Count -eq 0) { Write-Host "ok    $name"; return }
  $script:wrong++
  Write-Host "WRONG ${name}:"
  foreach ($p in $problems) { Write-Host "      $p" }
  foreach ($l in ($result.Out -split "`n")) { Write-Host "      | $l" }
}

function UserPathHolds($dir) {
  $p = (Get-Item -LiteralPath 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  @($p -split ';' | Where-Object { $_.TrimEnd('\') -ieq $dir.TrimEnd('\') }).Count
}

# UserPathExpands says what is wrong with the user's PATH as Windows keeps
# it: its kind, and whether the %USERPROFILE% entry is still written so.
function UserPathExpands {
  $key = Get-Item -LiteralPath 'HKCU:\Environment'
  $p = @()
  $kind = $key.GetValueKind('Path')
  if ($kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) { $p += "the user's PATH is kept as $kind, not ExpandString (REG_EXPAND_SZ)" }
  $value = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  if (@($value -split ';' | Where-Object { $_ -eq $probe }).Count -ne 1) { $p += "the user's PATH no longer holds $probe as written: $value" }
  $p
}

try {
  $name = "it installs cloudarq.exe, runs it, says the release's version, and puts the folder on the user's PATH"
  $dir = Join-Path $tmp 'bin 1'
  $r = Install $release $dir
  $p = @()
  if ($r.Code -ne 0) { $p += "exit $($r.Code), want 0" }
  $exe = Join-Path $dir 'cloudarq.exe'
  if (-not (Test-Path -LiteralPath $exe)) { $p += "no $exe" }
  elseif ((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant() -ne $sum) { $p += "$exe is not the release's $file" }
  if ($r.Out -notmatch [regex]::Escape("cloudarq $version for windows on $arch")) { $p += "no line says cloudarq $version for windows on $arch" }
  if (-not (($r.Out -split "`n") | Where-Object { $_.TrimEnd() -ceq $says })) { $p += "the installed binary did not say its version: no line is $says" }
  if ((UserPathHolds $dir) -ne 1) { $p += "the user's PATH holds $dir $(UserPathHolds $dir) times, not once" }
  $p += @(UserPathExpands)
  Report $name $r $p

  $name = "a second run replaces the binary and does not put the folder on PATH twice"
  [System.IO.File]::WriteAllText($exe, 'an older cloudarq')
  $r = Install $release $dir
  $p = @()
  if ($r.Code -ne 0) { $p += "exit $($r.Code), want 0" }
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant() -ne $sum) { $p += "$exe is still the older file" }
  if ((UserPathHolds $dir) -ne 1) { $p += "the user's PATH holds $dir $(UserPathHolds $dir) times, not once" }
  Report $name $r $p

  $name = "-Uninstall removes cloudarq.exe and its folder, and takes the folder off the user's PATH"
  $r = Install $release $dir -Uninstall
  $p = @()
  if ($r.Code -ne 0) { $p += "exit $($r.Code), want 0" }
  if (Test-Path -LiteralPath $exe) { $p += "$exe is still there" }
  if (Test-Path -LiteralPath $dir) { $p += "$dir is still there" }
  if ((UserPathHolds $dir) -ne 0) { $p += "the user's PATH still holds $dir" }
  $p += @(UserPathExpands)
  Report $name $r $p

  $name = '-Uninstall leaves a folder that holds other files, on the PATH'
  $dir = Join-Path $tmp 'bin 8'
  $r = Install $release $dir
  [System.IO.File]::WriteAllText((Join-Path $dir 'mine.txt'), 'not cloudarq')
  $r = Install $release $dir -Uninstall
  $p = @()
  if ($r.Code -ne 0) { $p += "exit $($r.Code), want 0" }
  if (Test-Path -LiteralPath (Join-Path $dir 'cloudarq.exe')) { $p += "$dir\cloudarq.exe is still there" }
  if (-not (Test-Path -LiteralPath (Join-Path $dir 'mine.txt'))) { $p += "$dir\mine.txt is gone" }
  if ((UserPathHolds $dir) -ne 1) { $p += "the user's PATH holds $dir $(UserPathHolds $dir) times, want 1" }
  Report $name $r $p

  $name = '-Uninstall leaves a folder that was there before the install, and a PATH entry the install did not add'
  $dir = Join-Path $tmp 'bin 9'
  New-Item -ItemType Directory -Path $dir | Out-Null
  Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value "$dir;$start" -Type ExpandString
  $r = Install $release $dir
  $p = @()
  if ($r.Code -ne 0) { $p += "install: exit $($r.Code), want 0" }
  $r = Install $release $dir -Uninstall
  if ($r.Code -ne 0) { $p += "uninstall: exit $($r.Code), want 0" }
  if (Test-Path -LiteralPath (Join-Path $dir 'cloudarq.exe')) { $p += "$dir\cloudarq.exe is still there" }
  if (-not (Test-Path -LiteralPath $dir)) { $p += "$dir, which was there before the install, is gone" }
  if ((UserPathHolds $dir) -ne 1) { $p += "the user's PATH holds $dir $(UserPathHolds $dir) times, want 1, as before the install" }
  if ($r.Out -notmatch [regex]::Escape("left $dir on your PATH: nothing shows this install put it there")) { $p += 'no line says the PATH entry was left, and why' }
  if ($r.Out -notmatch [regex]::Escape("left ${dir}: nothing shows this install made it")) { $p += 'no line says the folder was left, and why' }
  $p += @(UserPathExpands)
  Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value $start -Type ExpandString
  Report $name $r $p

  $name = 'a binary whose SHA-256 is not the one SHA256SUMS names stops it, and nothing is installed'
  $dir = Join-Path $tmp 'bin 2'
  $r = Install $tampered $dir
  $p = @()
  if ($r.Code -eq 0) { $p += 'exit 0, want non-zero' }
  if ($r.Out -notmatch [regex]::Escape("the SHA-256 of $file is")) { $p += 'no error names the mismatch' }
  if ($r.Out -notmatch 'nothing was installed') { $p += 'no error says nothing was installed' }
  if (Test-Path -LiteralPath $dir) { $p += "$dir was made" }
  Report $name $r $p

  $name = 'a SHA256SUMS that names no binary for this machine stops it, and nothing is installed'
  $dir = Join-Path $tmp 'bin 3'
  $r = Install $unnamed $dir
  $p = @()
  if ($r.Code -eq 0) { $p += 'exit 0, want non-zero' }
  if ($r.Out -notmatch [regex]::Escape("names no $file; nothing was installed")) { $p += "no error says SHA256SUMS names no $file" }
  if (Test-Path -LiteralPath $dir) { $p += "$dir was made" }
  Report $name $r $p

  $name = 'a SHA256SUMS that names the binary twice stops it, and nothing is installed'
  $dir = Join-Path $tmp 'bin 5'
  $r = Install $twice $dir
  $p = @()
  if ($r.Code -eq 0) { $p += 'exit 0, want non-zero' }
  if ($r.Out -notmatch [regex]::Escape("names $file 2 times, not once; nothing was installed")) { $p += "no error says SHA256SUMS names $file twice" }
  if (Test-Path -LiteralPath $dir) { $p += "$dir was made" }
  Report $name $r $p

  $name = 'an older cloudarq earlier on the PATH a new window reads is named as the one that runs'
  $old = Join-Path $tmp 'old'
  New-Item -ItemType Directory -Path $old | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $old 'cloudarq.exe'), 'an older cloudarq')
  Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value "$old;$start" -Type ExpandString
  $dir = Join-Path $tmp 'bin 6'
  $r = Install $release $dir
  Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value $start -Type ExpandString
  $p = @()
  if ($r.Code -ne 0) { $p += "exit $($r.Code), want 0" }
  $line = "$(Join-Path $old 'cloudarq.exe') comes before $dir on your PATH"
  if ($r.Out -notmatch [regex]::Escape($line)) { $p += "no line says $line" }
  Report $name $r $p

  $name = 'with no older cloudarq before it, no cloudarq is named'
  $dir = Join-Path $tmp 'bin 7'
  $r = Install $release $dir
  $p = @()
  if ($r.Code -ne 0) { $p += "exit $($r.Code), want 0" }
  if ($r.Out -match 'comes before') { $p += 'a line names a cloudarq that comes before it' }
  Report $name $r $p

  $name = 'an address that is not https is refused, and nothing is installed'
  $dir = Join-Path $tmp 'bin 4'
  $r = Install 'http://example.invalid/release' $dir
  $p = @()
  if ($r.Code -eq 0) { $p += 'exit 0, want non-zero' }
  if ($r.Out -notmatch 'is not an https address or a folder') { $p += 'no error refuses the address' }
  if (Test-Path -LiteralPath $dir) { $p += "$dir was made" }
  Report $name $r $p
} finally {
  # Written back as it was: SetEnvironmentVariable would keep it as REG_SZ.
  if ($hadUserPath) {
    Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value $savedUserPath -Type $savedKind
  } else {
    Remove-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path
  }
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($wrong -gt 0) { Write-Host "$wrong of $cases cases wrong"; exit 1 }
Write-Host "$cases cases, each as expected"
