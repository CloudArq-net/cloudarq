#!/bin/sh
# install.sh puts the cloudarq command line of one release on this machine,
# Linux or macOS, on Intel or ARM:
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.sh | sh
#
# and takes it off again, the binary and the line below that puts it on
# PATH, with the same line and --uninstall:
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.sh | sh -s -- --uninstall
#
# make release writes this file into each release with that release's
# version in place of the mark below, so it fetches that release's binary
# and that release's SHA256SUMS, never a mix of two releases. It checks the
# binary's SHA-256 against SHA256SUMS and installs nothing when they differ.
# It needs no administrator rights: the binary goes to ~/.local/bin, or to
# CLOUDARQ_INSTALL_DIR. When the install makes that folder, or folders
# above it, it writes how many in .cloudarq-folders-made there.
#
# If that folder is not on PATH, it adds one line that puts it there to the
# startup file of your login shell ($SHELL), so a new terminal finds
# cloudarq: zsh ~/.zshrc (in $ZDOTDIR when that is set); bash ~/.bashrc on
# Linux and, on macOS, the first of ~/.bash_profile, ~/.bash_login and
# ~/.profile that is there, the one a login bash reads, or a new
# ~/.bash_profile when none is; fish its own file,
# ~/.config/fish/conf.d/cloudarq.fish. The line sits between the marks
# '# >>> cloudarq >>>' and '# <<< cloudarq <<<', is written once however
# often this runs, and is the only change to that file; the output names the
# file. A block already there for another folder is left as it is, and the
# line for this one is printed instead. For any other shell, or with
# CLOUDARQ_NO_MODIFY_PATH=1, it changes no file of yours and prints the
# line instead.
#
# --uninstall takes off the binary and that marked block, from every
# startup file this script may have written, and removes the folders the
# install made once they are empty, nothing else. When a startup file it
# must change cannot be written, it changes nothing, the binary included,
# and names the file.
#
# SHA256SUMS comes from the same release as the binary, so it shows the
# download is whole, not who built it. The attestation does that:
#
#   gh attestation verify ~/.local/bin/cloudarq -R CloudArq-net/cloudarq \
#     --cert-identity-regex '^https://github\.com/CloudArq-net/cloudarq/\.github/workflows/release\.yml@refs/tags/v'
#
# CLOUDARQ_DOWNLOAD_BASE replaces the release's address with another https
# address or a local folder holding the release's files: a mirror, or a
# test.
#
# Everything is inside main, which runs on the last line, so a download cut
# short runs nothing.

main() {
  set -eu
  version='@VERSION@'
  base=${CLOUDARQ_DOWNLOAD_BASE:-https://github.com/CloudArq-net/cloudarq/releases/download/$version}
  dir=${CLOUDARQ_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}
  # The file in $dir that says how many folders the install made.
  record=.cloudarq-folders-made

  case ${1:-} in
    '') ;;
    --uninstall) uninstall; return ;;
    *) die "$1 is not an option; the only one is --uninstall" ;;
  esac

  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) die "this script is for Linux and macOS; on Windows, in PowerShell: powershell -c \"irm https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.ps1 | iex\"" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) die "no cloudarq is built for $(uname -m); there are builds for x86-64 and ARM64" ;;
  esac
  # An Intel shell on Apple silicon (Rosetta) says x86_64; the ARM build runs natively.
  if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2> /dev/null || true)" = 1 ]; then
    arch=arm64
  fi
  file=cloudarq_${os}_${arch}

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/cloudarq-install.XXXXXX") || die "could not make a temporary folder"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  say "cloudarq $version for $os on $arch"
  fetch SHA256SUMS "$tmp/SHA256SUMS"
  fetch "$file" "$tmp/$file"

  want=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || die "SHA256SUMS of $version names no $file; nothing was installed"
  named=$(printf '%s\n' "$want" | wc -l | tr -d ' ')
  [ "$named" = 1 ] || die "SHA256SUMS of $version names $file $named times, not once; nothing was installed"
  got=$(sha256 "$tmp/$file")
  [ "$got" = "$want" ] || die "the SHA-256 of $file is $got, and SHA256SUMS of $version says $want; nothing was installed"
  say "checked: SHA-256 $got"

  # How many folders, $dir and those above it, this run makes, so that
  # --uninstall can remove them again once they are empty.
  made=0
  d=$dir
  while [ ! -e "$d" ] && [ ! -L "$d" ]; do made=$((made + 1)); d=$(dirname "$d"); done
  mkdir -p "$dir" || die "could not make $dir"
  cp "$tmp/$file" "$dir/.cloudarq.new.$$" && chmod 755 "$dir/.cloudarq.new.$$" &&
    mv -f "$dir/.cloudarq.new.$$" "$dir/cloudarq" ||
    { rm -f "$dir/.cloudarq.new.$$"; die "could not write $dir/cloudarq"; }
  say "installed: $dir/cloudarq"
  if [ "$made" -gt 0 ]; then
    { printf '%s\n' "$made" > "$dir/$record"; } 2> /dev/null || say "could not write $dir/$record, so --uninstall will leave $dir"
  fi
  "$dir/cloudarq" version || die "$dir/cloudarq was installed but did not run"

  case ":${PATH:-}:" in
    *":$dir:"*)
      first=$(command -v cloudarq 2> /dev/null || true)
      if [ -n "$first" ] && [ "$first" != "$dir/cloudarq" ]; then
        say ""
        say "$first comes before $dir on your PATH, so cloudarq runs it, not this one."
        say "Remove it, or put $dir before its folder on PATH."
      fi
      ;;
    *) put_on_path ;;
  esac
}

# put_on_path adds the marked line that puts $dir on PATH to the startup
# file of the login shell, once, or says why it does not and prints the line.
put_on_path() {
  line="export PATH=$(quote "$dir"):\"\$PATH\""
  if [ "${CLOUDARQ_NO_MODIFY_PATH:-}" = 1 ]; then
    say ""
    say "$dir is not on your PATH, and CLOUDARQ_NO_MODIFY_PATH=1 keeps every file of yours as it is."
    say "Add it with this line, in your shell's startup file too:"
    say "  $line"
    return
  fi
  shell=${SHELL:-}
  shell=${shell##*/}
  rc=$(startup_file "$shell")
  if [ -z "$rc" ]; then
    say ""
    say "$dir is not on your PATH. Your login shell is ${shell:-not named in \$SHELL}, whose startup file this script does not know, so it changed none."
    say "Add it with this line, in your shell's startup file too:"
    say "  $line"
    return
  fi
  if [ "$shell" = fish ]; then line="set -gx PATH $(quote_fish "$dir") \$PATH"; fi
  if [ -f "$rc" ] && grep -q '^# >>> cloudarq >>>' "$rc"; then
    # A block counts only when it holds the very line this run would write.
    if block_lines "$rc" | grep -qxF "$line"; then
      say ""
      say "$rc already puts $dir on PATH (the cloudarq block); a new terminal finds cloudarq."
    else
      say ""
      say "$dir is not on your PATH, and $rc holds a cloudarq block for another folder, so this changed no file."
      say "To put $dir on PATH, use this line in that block in place of its own:"
      say "  $line"
      return
    fi
  else
    # A file that does not end in a newline gets one before the block, and
    # a file that is not there is made; the opening mark says which, so
    # that --uninstall leaves the file as it found it. A link is a file
    # that is there, even when what it points to is not, so it is never
    # marked as made and never removed.
    open='# >>> cloudarq >>>'
    if [ ! -e "$rc" ] && [ ! -L "$rc" ]; then
      open='# >>> cloudarq >>> (file made)'
      pre=''
    elif [ -s "$rc" ] && [ -n "$(tail -c 1 "$rc")" ]; then
      open='# >>> cloudarq >>> (newline added)'
      pre='\n'
    else
      pre=''
    fi
    # The braces send the shell's own word on a file it cannot open to
    # /dev/null too; the line below says it in ours.
    if mkdir -p "$(dirname "$rc")" 2> /dev/null &&
      { printf "$pre%s\n%s\n%s\n" "$open" "$line" '# <<< cloudarq <<<' >> "$rc"; } 2> /dev/null; then
      say ""
      say "added $dir to PATH in $rc, between the lines '# >>> cloudarq >>>' and '# <<< cloudarq <<<'; a new terminal finds cloudarq."
    else
      say ""
      say "$dir is not on your PATH, and $rc could not be written. Add it with this line, in your shell's startup file too:"
      say "  $line"
      return
    fi
  fi
  say "In this terminal, run: $line"
}

# block_lines prints the lines inside each cloudarq block of a file, each
# without the carriage return an editor may have put at its end.
block_lines() {
  awk '{ sub(/\r$/, "") } /^# >>> cloudarq >>>/ { b = 1; next } /^# <<< cloudarq <<</ { b = 0; next } b' "$1"
}

# startup_file names the file a new terminal of the shell reads, or nothing.
startup_file() {
  case $1 in
    zsh) printf '%s\n' "${ZDOTDIR:-$HOME}/.zshrc" ;;
    bash)
      # A new terminal on macOS starts a login bash, which reads the first
      # of these that is there and none after it, so a ~/.bash_profile made
      # beside a ~/.profile would hide the ~/.profile.
      if [ "$(uname -s)" = Darwin ]; then
        for f in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
          if [ -e "$f" ] || [ -L "$f" ]; then printf '%s\n' "$f"; return; fi
        done
        printf '%s\n' "$HOME/.bash_profile"
      else
        printf '%s\n' "$HOME/.bashrc"
      fi
      ;;
    fish) printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/cloudarq.fish" ;;
  esac
}

# uninstall takes off $dir/cloudarq and each marked block this script wrote,
# in every startup file it writes to, and touches nothing else. It first
# works out what each startup file becomes and whether it can be written,
# and changes nothing, the binary included, when one cannot.
uninstall() {
  # The files ZDOTDIR and XDG_CONFIG_HOME name now, and the ones they name
  # when not set, since the install may have run with other values.
  set -- "$(startup_file zsh)" "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.bash_login" \
    "$HOME/.profile" "$(startup_file fish)" "$HOME/.config/fish/conf.d/cloudarq.fish"
  work=$(mktemp -d "${TMPDIR:-/tmp}/cloudarq-uninstall.XXXXXX") || die "could not make a temporary folder"
  trap 'rm -rf "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  i=0
  for rc do
    i=$((i + 1))
    plan "$work/$i" "$rc"
  done
  if [ -e "$dir/cloudarq" ] || [ -L "$dir/cloudarq" ]; then
    [ -w "$dir" ] || die "cannot remove $dir/cloudarq: $dir is not writable; nothing was changed"
    rm -f "$dir/cloudarq" 2> /dev/null || die "could not remove $dir/cloudarq; nothing was changed"
    say "removed: $dir/cloudarq"
  else
    say "no $dir/cloudarq to remove"
  fi
  i=0
  for rc do
    i=$((i + 1))
    apply "$work/$i" "$rc"
  done
  unmake
}

# plan works out what one startup file becomes, without changing it: in
# $1.do, none (no block, or a file named earlier in the list), write (the
# file's new bytes in $1.out), remove (a file the install made, holding
# nothing else), same (no line is a mark this script writes) or open (a
# block with no closing mark). It stops everything, before any change, when
# the file or its folder cannot be written. plan at file
plan() {
  at=$1 rc=$2
  echo none > "$at.do"
  # A file named twice is planned once, at its first place in the list.
  if [ -f "$work/seen" ] && grep -qxF -- "$rc" "$work/seen"; then return 0; fi
  printf '%s\n' "$rc" >> "$work/seen"
  [ -f "$rc" ] && grep -q '^# >>> cloudarq >>>' "$rc" || return 0
  # The lines from each opening mark to its closing mark go; when the
  # opening mark says a newline was added and the block ends the file,
  # that newline goes too. A mark is read without the CR an editor may
  # have put before its newline; when the block's lines end with CR LF,
  # the newline the install added became CR LF too, and both go. A block
  # with no closing mark leaves the file as it is, since where it ends is
  # not known. The exit says what is left: 0 the lines in $at.out, 5
  # nothing of a file the install made, 4 a block with no end.
  st=0
  awk '
    { l = $0; cr = sub(/\r$/, "", l) }
    !skip && l ~ /^# >>> cloudarq >>>( \((newline added|file made)\))?$/ {
      skip = 1; added = (l ~ /newline added/); made = made || (l ~ /file made/); bcr = cr; next
    }
    skip && l == "# <<< cloudarq <<<" { skip = 0; trim = added; tcr = bcr; next }
    skip { next }
    { if (n) print last; last = $0; n = 1; trim = 0 }
    END {
      if (skip) exit 4
      if (n) { if (trim && tcr) sub(/\r$/, "", last); printf "%s", last; if (!trim) printf "\n" }
      else if (made) exit 5
    }
  ' "$rc" > "$at.out" 2> /dev/null || st=$?
  case $st in
    0) if cmp -s "$at.out" "$rc"; then echo same > "$at.do"; else echo write > "$at.do"; fi ;;
    # A file the install made goes, unless it is a link, which stays a link.
    5) if [ -L "$rc" ]; then echo write > "$at.do"; else echo remove > "$at.do"; fi ;;
    4) echo open > "$at.do" ;;
    *) die "could not read $rc; nothing was changed" ;;
  esac
  case $(cat "$at.do") in
    write) [ -w "$rc" ] || die "cannot write $rc, which holds the cloudarq block; nothing was changed. Make it writable (chmod u+w '$rc') and run this again" ;;
    remove) [ -w "$(dirname "$rc")" ] || die "cannot remove $rc, which the install made: its folder is not writable; nothing was changed. Make it writable and run this again" ;;
  esac
}

# apply does what plan worked out for one startup file. A file is written
# into, not moved over, so a startup file that is a link stays a link, with
# its own permissions. apply at file
apply() {
  at=$1 rc=$2
  case $(cat "$at.do") in
    write)
      { cat "$at.out" > "$rc"; } 2> /dev/null || die "could not write $rc"
      say "took the cloudarq block off $rc"
      ;;
    remove)
      rm -f "$rc" 2> /dev/null || die "could not remove $rc"
      say "removed: $rc"
      ;;
    same) say "left $rc as it is: no line in it is a cloudarq mark this script writes" ;;
    open) say "left $rc as it is: it has a '# >>> cloudarq >>>' line with no '# <<< cloudarq <<<' after it; take the block off by hand" ;;
  esac
}

# unmake removes $dir, and the folders above it the install made, each only
# when it is empty: rmdir removes no folder that holds anything. The record
# goes only with $dir, so a later --uninstall, once the files that kept
# $dir are gone, can still remove the folders the install made.
unmake() {
  [ -d "$dir" ] || return 0
  n=0
  if [ -f "$dir/$record" ]; then
    n=$(cat "$dir/$record") || n=0
    case $n in '' | *[!0-9]*) n=0 ;; esac
  fi
  if [ "$n" -eq 0 ]; then
    say "left $dir: nothing shows this install made it"
    return 0
  fi
  for f in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    [ "$f" = "$dir/$record" ] && continue
    say "left $dir, which the install made: it holds other files"
    return 0
  done
  rm -f "$dir/$record" || die "could not remove $dir/$record"
  if ! rmdir "$dir" 2> /dev/null; then
    { printf '%s\n' "$n" > "$dir/$record"; } 2> /dev/null || say "could not write $dir/$record back, so a later --uninstall will leave $dir"
    say "left $dir, which the install made: it could not be removed"
    return 0
  fi
  say "removed the folder the install made: $dir"
  d=$(dirname "$dir")
  n=$((n - 1))
  while [ "$n" -gt 0 ] && [ "$d" != / ] && [ "$d" != . ]; do
    if ! rmdir "$d" 2> /dev/null; then
      if [ -n "$(ls -A "$d" 2> /dev/null)" ]; then
        say "left $d, which the install made: it holds other files"
      else
        say "left $d, which the install made: it could not be removed"
      fi
      return 0
    fi
    say "removed the folder the install made: $d"
    d=$(dirname "$d")
    n=$((n - 1))
  done
}

# quote writes its argument as one single-quoted word for sh.
quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# quote_fish writes its argument as one single-quoted word for fish, which
# reads \' as a quote and \\ as a backslash inside one, and nothing else.
quote_fish() { printf "'%s'" "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e "s/'/\\\\'/g")"; }

say() { printf '%s\n' "$*"; }
die() { printf 'cloudarq install: %s\n' "$*" >&2; exit 1; }

fetch() { # fetch name destination
  case $base in
    https://*)
      # curl alone keeps every redirect on https; wget does not.
      command -v curl > /dev/null 2>&1 || die "curl is not here to download $base/$1; install curl and run this again"
      curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$base/$1" || die "could not download $base/$1"
      ;;
    *://*) die "CLOUDARQ_DOWNLOAD_BASE $base is not an https address or a folder" ;;
    *) cp "$base/$1" "$2" 2> /dev/null || die "no $1 in $base" ;;
  esac
}

sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  else
    die "neither sha256sum nor shasum is here to check the download"
  fi
}

main "$@"
