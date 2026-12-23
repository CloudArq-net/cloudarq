# install.ps1 puts the cloudarq command line of one release on this Windows
# machine, on x64 or ARM64, from PowerShell:
#
#   powershell -c "irm https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.ps1 | iex"
#
# and takes it off again, cloudarq.exe and the PATH entry, with -Uninstall:
#
#   powershell -c "& ([scriptblock]::Create((irm https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.ps1))) -Uninstall"
#
# The uninstall takes the folder off your PATH only when the install put it
# there, and removes the folder only when the install made it, each only
# when cloudarq.exe was the last file in it, so a folder of your own named
# in CLOUDARQ_INSTALL_DIR keeps its place. The install records what it did
# in .cloudarq-install, a file beside cloudarq.exe.
#
# make release writes this file into each release with that release's
# version in place of the mark below, so it fetches that release's binary
# and that release's SHA256SUMS, never a mix of two releases. It checks the
# binary's SHA-256 against SHA256SUMS and installs nothing when they differ.
# It needs no administrator rights: the binary goes to
# %LOCALAPPDATA%\Programs\cloudarq\cloudarq.exe, or to the folder
# CLOUDARQ_INSTALL_DIR names, and that folder is added to your own PATH.
# An older cloudarq in a folder that comes first on the PATH a new window
# reads, the machine's and then your own, is named, since it is the one that
# runs.
#
# SHA256SUMS comes from the same release as the binary, so it shows the
# download is whole, not who built it. The attestation does that:
#
#   gh attestation verify "$env:LOCALAPPDATA\Programs\cloudarq\cloudarq.exe" -R CloudArq-net/cloudarq `
#     --cert-identity-regex '^https://github\.com/CloudArq-net/cloudarq/\.github/workflows/release\.yml@refs/tags/v'
#
# CLOUDARQ_DOWNLOAD_BASE replaces the release's address with another https
# address or a local folder holding the release's files: a mirror, or a
# test.
#
# It never calls exit, which would close the window irm | iex runs in; a
# failure is an error that says what went wrong. Everything is inside
# Install-Cloudarq and Uninstall-Cloudarq, one of which runs on the last
# line, so a download cut short runs nothing.

param([switch]$Uninstall)

function Install-Cloudarq {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  $version = '@VERSION@'

  $base = $env:CLOUDARQ_DOWNLOAD_BASE
  if (-not $base) { $base = "https://github.com/CloudArq-net/cloudarq/releases/download/$version" }
  $dir = $env:CLOUDARQ_INSTALL_DIR
  if (-not $dir) {
    if (-not $env:LOCALAPPDATA) { throw 'cloudarq install: LOCALAPPDATA is not set; set CLOUDARQ_INSTALL_DIR to the folder to install into' }
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\cloudarq'
  }

  if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
    throw 'cloudarq install: this script is for Windows; on Linux and macOS: curl --proto ''=https'' --tlsv1.2 -fsSL https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.sh | sh'
  }

  # The machine's processor, not this PowerShell's: a 32-bit or emulated
  # PowerShell on a 64-bit machine names its own.
  $machine = $env:PROCESSOR_ARCHITEW6432
  if (-not $machine) { $machine = $env:PROCESSOR_ARCHITECTURE }
  try {
    $os = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    if ($os) { $machine = "$os" }
  } catch { }
  switch ($machine.ToUpperInvariant()) {
    { $_ -in 'AMD64', 'X64' } { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { throw "cloudarq install: no cloudarq is built for $machine; there are builds for x64 and ARM64" }
  }
  $file = "cloudarq_windows_$arch.exe"

  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('cloudarq-install-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    Write-Host "cloudarq $version for windows on $arch"
    if ($base -match '^https://') {
      # Windows PowerShell 5.1 may not offer TLS 1.2 unless asked.
      try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    } elseif ($base -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
      throw "cloudarq install: CLOUDARQ_DOWNLOAD_BASE $base is not an https address or a folder"
    }
    foreach ($name in 'SHA256SUMS', $file) {
      $to = Join-Path $tmp $name
      if ($base -match '^https://') {
        try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $to }
        catch { throw "cloudarq install: could not download $base/$name`: $($_.Exception.Message)" }
      } else {
        $from = Join-Path $base $name
        if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { throw "cloudarq install: no $name in $base" }
        Copy-Item -LiteralPath $from -Destination $to
      }
    }

    $named = @()
    foreach ($line in Get-Content -LiteralPath (Join-Path $tmp 'SHA256SUMS')) {
      $fields = $line.Trim() -split '\s+'
      if ($fields.Count -eq 2 -and ($fields[1] -eq $file -or $fields[1] -eq "*$file")) { $named += $fields[0].ToLowerInvariant() }
    }
    if ($named.Count -eq 0) { throw "cloudarq install: SHA256SUMS of $version names no $file; nothing was installed" }
    if ($named.Count -ne 1) { throw "cloudarq install: SHA256SUMS of $version names $file $($named.Count) times, not once; nothing was installed" }
    $want = $named[0]
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $tmp $file)).Hash.ToLowerInvariant()
    if ($got -ne $want) { throw "cloudarq install: the SHA-256 of $file is $got, and SHA256SUMS of $version says $want; nothing was installed" }
    Write-Host "checked: SHA-256 $got"

    # What this install does that -Uninstall may undo, and only that: the
    # folder it made, and the PATH entry it added, kept in a file beside
    # cloudarq.exe with what an earlier install recorded there.
    $record = Join-Path $dir '.cloudarq-install'
    $facts = @()
    if (-not (Test-Path -LiteralPath $dir)) { $facts += 'folder made' }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    if (Test-Path -LiteralPath $record -PathType Leaf) { $facts += @(Get-Content -LiteralPath $record) }
    $exe = Join-Path $dir 'cloudarq.exe'
    # Copied beside it first and then put in its place, so a copy cut short
    # leaves the cloudarq.exe that was there, never part of a new one.
    $new = Join-Path $dir ".cloudarq.new.$PID.exe"
    try {
      Copy-Item -LiteralPath (Join-Path $tmp $file) -Destination $new -Force
      # [NullString]: PowerShell would pass $null to .NET as "", which
      # Replace refuses as a backup file's name.
      if (Test-Path -LiteralPath $exe) { [System.IO.File]::Replace($new, $exe, [NullString]::Value) }
      else { [System.IO.File]::Move($new, $exe) }
    } catch {
      Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
      throw "cloudarq install: could not write $exe`: $($_.Exception.Message)"
    }
    Write-Host "installed: $exe"

    # The PATH as written, so that a %NAME% in it stays a name, and written
    # back as a value Windows expands (REG_EXPAND_SZ), as Windows keeps it.
    # SetEnvironmentVariable would write a plain string, and every %NAME% in
    # the PATH, Windows' own %USERPROFILE% entry among them, would stop
    # naming a folder.
    $userPath = (Get-Item -LiteralPath 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $parts = @()
    if ($userPath) { $parts = $userPath -split ';' | Where-Object { $_ } }
    $mine = $dir.TrimEnd('\')
    if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $mine })) {
      Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value ((@($parts) + $dir) -join ';') -Type ExpandString
      # Setting and clearing a variable of our own tells the programs that
      # are open, Explorer among them, that the environment changed.
      [Environment]::SetEnvironmentVariable('CLOUDARQ_INSTALL_PATH_CHANGED', '1', 'User')
      [Environment]::SetEnvironmentVariable('CLOUDARQ_INSTALL_PATH_CHANGED', $null, 'User')
      Write-Host "added $dir to your PATH; windows opened from now on find cloudarq"
      $facts += 'path added'
    }
    $facts = @($facts | Where-Object { $_ -in 'folder made', 'path added' } | Select-Object -Unique)
    if ($facts.Count -gt 0) {
      try { Set-Content -LiteralPath $record -Value $facts -Encoding Ascii }
      catch { Write-Host "could not write $record, so -Uninstall will leave $dir, and leave it on your PATH" }
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $mine })) { $env:Path = "$env:Path;$dir" }

    & $exe version
    if ($LASTEXITCODE -ne 0) { throw "cloudarq install: $exe was installed but did not run (exit $LASTEXITCODE)" }

    # A window opened from now on looks through the machine's PATH and then
    # your own, so an older cloudarq in a folder before this one is the one
    # it runs. Each folder is tried with each of PATHEXT, as Windows does.
    $exts = @(($env:PATHEXT -split ';') | Where-Object { $_ })
    if ($exts.Count -eq 0) { $exts = @('.COM', '.EXE', '.BAT', '.CMD') }
    $first = $null
    foreach ($scope in 'Machine', 'User') {
      $folders = [Environment]::GetEnvironmentVariable('Path', $scope)
      if (-not $folders) { continue }
      foreach ($folder in ($folders -split ';' | Where-Object { $_ })) {
        if ($folder.TrimEnd('\') -ieq $mine) { break }
        foreach ($ext in $exts) {
          # A folder that is no folder, or a name Windows refuses, is passed over.
          try { $candidate = [System.IO.Path]::Combine($folder, "cloudarq$ext") } catch { continue }
          if ([System.IO.File]::Exists($candidate)) { $first = $candidate; break }
        }
        if ($first) { break }
      }
      if ($first -or (($folders -split ';') | Where-Object { $_.TrimEnd('\') -ieq $mine })) { break }
    }
    if ($first) {
      Write-Host ''
      Write-Host "$first comes before $dir on your PATH, so cloudarq runs it, not this one."
      Write-Host "Remove it, or put $dir before its folder on PATH."
    }
  } finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}

function Uninstall-Cloudarq {
  $ErrorActionPreference = 'Stop'
  $dir = $env:CLOUDARQ_INSTALL_DIR
  if (-not $dir) {
    if (-not $env:LOCALAPPDATA) { throw 'cloudarq uninstall: LOCALAPPDATA is not set; set CLOUDARQ_INSTALL_DIR to the folder cloudarq is in' }
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\cloudarq'
  }
  $exe = Join-Path $dir 'cloudarq.exe'
  # What the install recorded it did: see there. Only that is undone.
  $record = Join-Path $dir '.cloudarq-install'
  $facts = @()
  if (Test-Path -LiteralPath $record -PathType Leaf) { $facts = @(Get-Content -LiteralPath $record) }
  if (Test-Path -LiteralPath $exe) {
    try { Remove-Item -LiteralPath $exe -Force }
    catch { throw "cloudarq uninstall: could not remove $exe`: $($_.Exception.Message); close any window running cloudarq and run this again" }
    Write-Host "removed: $exe"
  } else {
    Write-Host "no $exe to remove"
  }

  # The folder leaves your PATH, and goes, only when nothing but the record
  # is left in it, and each only when the install recorded it did that.
  if ((Test-Path -LiteralPath $dir) -and @(Get-ChildItem -LiteralPath $dir -Force | Where-Object { $_.Name -ne '.cloudarq-install' }).Count -gt 0) {
    Write-Host "$dir holds other files, so it stays, and stays on your PATH"
    return
  }
  if (Test-Path -LiteralPath $record) { Remove-Item -LiteralPath $record -Force }
  if (Test-Path -LiteralPath $dir) {
    if ($facts -contains 'folder made') {
      Remove-Item -LiteralPath $dir -Force
      Write-Host "removed: $dir"
    } else {
      Write-Host "left ${dir}: nothing shows this install made it"
    }
  }
  $mine = $dir.TrimEnd('\')
  # Read and written as the install writes it: see there.
  $userPath = (Get-Item -LiteralPath 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  $parts = @()
  if ($userPath) { $parts = @($userPath -split ';' | Where-Object { $_ }) }
  $kept = @($parts | Where-Object { $_.TrimEnd('\') -ine $mine })
  if ($kept.Count -eq $parts.Count) { return }
  if ($facts -notcontains 'path added') {
    Write-Host "left $dir on your PATH: nothing shows this install put it there"
    return
  }
  Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value ($kept -join ';') -Type ExpandString
  [Environment]::SetEnvironmentVariable('CLOUDARQ_INSTALL_PATH_CHANGED', '1', 'User')
  [Environment]::SetEnvironmentVariable('CLOUDARQ_INSTALL_PATH_CHANGED', $null, 'User')
  Write-Host "took $dir off your PATH"
}

if ($Uninstall) { Uninstall-Cloudarq } else { Install-Cloudarq }
