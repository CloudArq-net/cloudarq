#!/usr/bin/env bash
# install_test.sh holds scripts/install/install.sh to what the one line
# promises, on this machine (Linux or macOS), with the script read from
# standard input by sh as `curl ... | sh` reads it, against a folder that
# stands in for a release: the command line built here for this machine,
# named as a release names it, and a SHA256SUMS over it.
#
#   - it installs the binary into CLOUDARQ_INSTALL_DIR, runs it, and says
#     the release's version, written into the script as make release does;
#   - a folder that is not on PATH is put on it by one marked block in the
#     startup file of the login shell: ~/.bashrc for bash on Linux; for
#     bash on macOS the first of ~/.bash_profile, ~/.bash_login and
#     ~/.profile that is there, a login bash still reading it, or a new
#     ~/.bash_profile (each case told by a uname of its own which system it
#     is on); ~/.zshrc for zsh, and fish's own conf.d/cloudarq.fish, the
#     folder quoted as fish reads a single-quoted word; the block, read by
#     sh, finds cloudarq, even in a folder whose name holds a space and a
#     quote; a second run writes no second block; a block for another folder
#     is left as it is; another shell, or CLOUDARQ_NO_MODIFY_PATH=1, changes
#     no file and gets the line instead; a folder already on PATH changes
#     none;
#   - --uninstall takes off the binary and the block and leaves each startup
#     file as it was before the install, byte for byte, a link still a link,
#     a link to no file never removed, lines ended with CR LF too, and the
#     fish file gone; it looks where ZDOTDIR and XDG_CONFIG_HOME point and
#     where they point when not set; it removes the folders the install
#     made once they are empty, a later --uninstall too when the first left
#     them holding other files, and leaves the others, saying why; with a
#     startup file it cannot write, it changes nothing and names the file,
#     and the install says so in its own words;
#   - a binary whose SHA-256 is not the one SHA256SUMS names stops it with a
#     line that says so, and nothing is installed;
#   - so does a SHA256SUMS that names no binary for this machine;
#   - an address that is not https is refused before anything is fetched;
#   - a second run replaces the first one's binary;
#   - an older cloudarq earlier on PATH than the folder is named, since it
#     is the one that runs;
#   - with no curl it stops and says so, and fetches nothing another way.
#
# usage: scripts/install/install_test.sh
#        INSTALL_TEST_SH=/bin/dash scripts/install/install_test.sh
set -uo pipefail
export LC_ALL=C
# The script reads these; each case gives its own.
unset ZDOTDIR XDG_CONFIG_HOME CLOUDARQ_NO_MODIFY_PATH

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/install_test.XXXXXX") || { echo "install_test: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$tmp"' EXIT

version=v0.99.0 # a version no release carries
case $(uname -s) in Linux) os=linux ;; Darwin) os=darwin ;; *) echo "install_test: runs on Linux or macOS" >&2; exit 2 ;; esac
arch=$(go env GOARCH) || { echo "install_test: go is not on PATH" >&2; exit 2; }
file=cloudarq_${os}_$arch

marks=$(grep -c '@VERSION@' "$here/install.sh")
[ "$marks" = 1 ] || { echo "install_test: install.sh holds the mark @VERSION@ $marks times, not once" >&2; exit 2; }
script=$tmp/install.sh
sed "s/@VERSION@/$version/" "$here/install.sh" > "$script"

# The release: the command line for this machine and its SHA256SUMS.
release=$tmp/release
mkdir -p "$release"
(cd "$root" && CGO_ENABLED=0 GOWORK=off go build -trimpath -o "$release/$file" ./cmd/cloudarq) ||
  { echo "install_test: could not build the command line" >&2; exit 2; }
(cd "$release" && shasum -a 256 "$file" > SHA256SUMS) || { echo "install_test: could not sum $file" >&2; exit 2; }
# The line the binary itself prints for version. The script's own first
# line also starts "cloudarq ", so only this exact line shows the installed
# binary ran.
says=$("$release/$file" version) || { echo "install_test: the built $file did not run" >&2; exit 2; }
[ -n "$says" ] || { echo "install_test: the built $file printed no version line" >&2; exit 2; }

# A release whose SHA256SUMS names another binary's sum.
tampered=$tmp/tampered
mkdir -p "$tampered" && cp "$release/$file" "$tampered/" &&
  printf '%064d  %s\n' 0 "$file" > "$tampered/SHA256SUMS" || exit 2
# A release whose SHA256SUMS names no binary for this machine.
unnamed=$tmp/unnamed
mkdir -p "$unnamed" && cp "$release/$file" "$unnamed/" &&
  printf '%064d  %s\n' 0 cloudarq_plan9_mips > "$unnamed/SHA256SUMS" || exit 2

# A release whose SHA256SUMS names the binary twice, the right sum last.
twice=$tmp/twice
mkdir -p "$twice" && cp "$release/$file" "$twice/" &&
  { printf '%064d  %s\n' 0 "$file"; cat "$release/SHA256SUMS"; } > "$twice/SHA256SUMS" || exit 2

# A machine of another system, for the cases about where a shell's startup
# file is, which differs between Linux and macOS: a folder whose uname says
# that system, put first on PATH, and a release whose binary for it is the
# one built here, so the case runs the same on either.
case $arch in amd64) machine=x86_64 ;; *) machine=$arch ;; esac
system() { # system Linux|Darwin: makes $tmp/uname.<system> and $tmp/release.<system>
  local s=$1 o
  case $1 in Linux) o=linux ;; Darwin) o=darwin ;; esac
  mkdir -p "$tmp/uname.$s" "$tmp/release.$s" && cp "$release/$file" "$tmp/release.$s/cloudarq_${o}_$arch" &&
    (cd "$tmp/release.$s" && shasum -a 256 "cloudarq_${o}_$arch" > SHA256SUMS) &&
    printf '#!/bin/sh\ncase $1 in -s) echo %s ;; -m) echo %s ;; esac\n' "$s" "$machine" > "$tmp/uname.$s/uname" &&
    chmod 755 "$tmp/uname.$s/uname" || exit 2
}
system Linux
system Darwin
linux=$tmp/uname.Linux
linuxrelease=$tmp/release.Linux
mac=$tmp/uname.Darwin
macrelease=$tmp/release.Darwin

# sh by its path, so a PATH given to the script need not hold it;
# INSTALL_TEST_SH names another, such as /bin/dash.
sh=${INSTALL_TEST_SH:-$(command -v sh)} || { echo "install_test: sh is not on PATH" >&2; exit 2; }
[ -x "$sh" ] || { echo "install_test: $sh is not a program" >&2; exit 2; }

cases=0
wrong=0
skipped=0

# install runs the script as `curl | sh` does, with the base and folder
# given, PATH as given, and the rest of its arguments given to the script
# as `sh -s --` gives them; HOME is the case's own folder and SHELL the login
# shell $login (bash unless a case says otherwise), so no startup file of
# this machine is touched. It prints its output's file.
login=/bin/bash
install() { # install base dir path [arguments...]
  local out=$tmp/out.$((cases + 1)) base=$1 dir=$2 path=$3
  shift 3
  mkdir -p "$tmp/home.$((cases + 1))"
  CLOUDARQ_DOWNLOAD_BASE=$base CLOUDARQ_INSTALL_DIR=$dir PATH=$path HOME=$tmp/home.$((cases + 1)) SHELL=$login \
    "$sh" -s -- "$@" < "$script" > "$out" 2>&1
  echo $? > "$out.status"
  printf '%s\n' "$out"
}
home() { printf '%s\n' "$tmp/home.$((cases + 1))"; } # the next case's HOME

# blocks counts the opening marks in a file.
blocks() { grep -c '^# >>> cloudarq >>>' "$1" 2> /dev/null || true; }

report() { # report problems... (none means ok)
  cases=$((cases + 1))
  if [ $# -eq 0 ]; then
    printf 'ok    %s\n' "$name"
  else
    wrong=$((wrong + 1))
    printf 'WRONG %s:\n' "$name"; printf '      %s\n' "$@"
    sed 's/^/      | /' "$out"
  fi
}
skip() { # skip why: a case this machine cannot run, named in the output and the count
  skipped=$((skipped + 1))
  printf 'NOT RUN %s: %s\n' "$name" "$1"
}

name="it installs the binary, runs it, says the release's version, and puts a folder not on PATH on it in ~/.bashrc"
dir=$tmp/bin.1
h=$(home)
printf 'alias ll="ls -l"\n' > "$h.before"
mkdir -p "$h" && cp "$h.before" "$h/.bashrc"
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
[ -x "$dir/cloudarq" ] || problems+=("no executable $dir/cloudarq")
cmp -s "$release/$file" "$dir/cloudarq" || problems+=("$dir/cloudarq is not the release's $file")
grep -qF "cloudarq $version for linux on $arch" "$out" || problems+=("no line says cloudarq $version for linux on $arch")
grep -qxF "$says" "$out" || problems+=("the installed binary did not say its version: no line is $says")
[ -z "$(find "$dir" -name '.cloudarq.new.*')" ] || problems+=("a temporary file was left in $dir")
[ "$(blocks "$h/.bashrc")" = 1 ] || problems+=("$h/.bashrc holds $(blocks "$h/.bashrc") cloudarq blocks, want 1")
[ "$(head -n 1 "$h/.bashrc")" = 'alias ll="ls -l"' ] || problems+=("$h/.bashrc lost its own first line")
grep -qF "added $dir to PATH in $h/.bashrc" "$out" || problems+=("no line names $h/.bashrc as the file changed")
found=$(HOME=$h PATH=/usr/bin:/bin "$sh" -c '. "$HOME/.bashrc" 2> /dev/null; command -v cloudarq')
[ "$found" = "$dir/cloudarq" ] || problems+=("a shell reading $h/.bashrc finds cloudarq at '$found', want $dir/cloudarq")
report "${problems[@]+"${problems[@]}"}"
bash1=$h

name="a second run with the folder still not on PATH writes no second block"
h=$(home)
mkdir -p "$h" && cp "$bash1/.bashrc" "$h/.bashrc"
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
[ "$(blocks "$h/.bashrc")" = 1 ] || problems+=("$h/.bashrc holds $(blocks "$h/.bashrc") cloudarq blocks, want 1")
cmp -s "$bash1/.bashrc" "$h/.bashrc" || problems+=("the second run changed $h/.bashrc")
grep -qF "already puts $dir on PATH" "$out" || problems+=("no line says the block is already there")
report "${problems[@]+"${problems[@]}"}"
bash2=$h

name="a block that puts another folder on PATH is not taken for this one: no file changes, and the line is given"
dir=$tmp/bin.18
h=$(home)
mkdir -p "$h" && printf '# mine\n# >>> cloudarq >>>\nexport PATH=%s:"$PATH"\n# <<< cloudarq <<<\n' "'$tmp/elsewhere'" > "$h/.bashrc" &&
  cp "$h/.bashrc" "$h.before" || exit 2
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
cmp -s "$h.before" "$h/.bashrc" || problems+=("$h/.bashrc was changed: $(diff "$h.before" "$h/.bashrc" | tr '\n' ' ')")
! grep -qF "already puts $dir on PATH" "$out" || problems+=("it says the block for another folder puts $dir on PATH")
grep -qF "$h/.bashrc holds a cloudarq block for another folder" "$out" || problems+=("no line says the block is for another folder")
grep -qF "export PATH='$dir':\"\$PATH\"" "$out" || problems+=("no line puts $dir on PATH")
report "${problems[@]+"${problems[@]}"}"

name="--uninstall takes off the binary and the block, and ~/.bashrc is as it was before the install"
h=$(home)
mkdir -p "$h" && cp "$bash2/.bashrc" "$h/.bashrc"
ln -s .bashrc "$h/.bashrc.link" 2> /dev/null
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
[ ! -e "$dir/cloudarq" ] || problems+=("$dir/cloudarq is still there")
cmp -s "$bash1.before" "$h/.bashrc" || problems+=("$h/.bashrc is not as it was before the install: $(diff "$bash1.before" "$h/.bashrc" | tr '\n' ' ')")
grep -qF "removed: $dir/cloudarq" "$out" || problems+=("no line says the binary was removed")
grep -qF "took the cloudarq block off $h/.bashrc" "$out" || problems+=("no line names $h/.bashrc")
report "${problems[@]+"${problems[@]}"}"

name="--uninstall takes off a block whose lines an editor ended with CR LF, and leaves the rest of each file byte for byte"
dir=$tmp/bin.20
h=$(home)
pathline="export PATH='$dir':\"\$PATH\""
mkdir -p "$h" || exit 2
# A block in the middle of a file, one after a newline the install added,
# and one in a file the install made, each line then ended with CR LF.
printf 'a\r\n# >>> cloudarq >>>\r\n%s\r\n# <<< cloudarq <<<\r\nb\r\n' "$pathline" > "$h/.bashrc"
printf 'a\r\nb\r\n' > "$h.bashrc.want"
printf 'export A=1\r\n# >>> cloudarq >>> (newline added)\r\n%s\r\n# <<< cloudarq <<<\r\n' "$pathline" > "$h/.bash_profile"
printf 'export A=1' > "$h.bash_profile.want"
printf '# >>> cloudarq >>> (file made)\r\n%s\r\n# <<< cloudarq <<<\r\n' "$pathline" > "$h/.profile"
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
for f in .bashrc .bash_profile; do
  cmp -s "$h$f.want" "$h/$f" || problems+=("$h/$f is not as it was: $(od -c "$h/$f" | head -n 4 | tr '\n' ' ')")
  grep -qF "took the cloudarq block off $h/$f" "$out" || problems+=("no line names $h/$f")
done
[ ! -e "$h/.profile" ] || problems+=("$h/.profile, which the install made, is still there: $(od -c "$h/.profile" | head -n 2 | tr '\n' ' ')")
report "${problems[@]+"${problems[@]}"}"

name="--uninstall does not say it took a block off a file it left as it was"
dir=$tmp/bin.21
h=$(home)
mkdir -p "$h" && printf '# >>> cloudarq >>> of my own\nexport B=2\n' > "$h/.bashrc" && cp "$h/.bashrc" "$h.before" || exit 2
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
cmp -s "$h.before" "$h/.bashrc" || problems+=("$h/.bashrc was changed")
! grep -qF "took the cloudarq block off $h/.bashrc" "$out" || problems+=("it says it took a block off $h/.bashrc, which it left as it was")
grep -qF "left $h/.bashrc as it is" "$out" || problems+=("no line says $h/.bashrc was left as it is")
report "${problems[@]+"${problems[@]}"}"

name="--uninstall removes the folders the install made, once they are empty"
h=$(home)
dir=$h/.local/bin
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
[ ! -e "$h/.local" ] || problems+=("$h/.local is still there, holding: $(cd "$h/.local" && find . | tr '\n' ' ')")
grep -qxF "removed the folder the install made: $h/.local/bin" "$out" || problems+=("no line says $h/.local/bin was removed")
grep -qxF "removed the folder the install made: $h/.local" "$out" || problems+=("no line says $h/.local was removed")
[ -z "$(ls -A "$h")" ] || problems+=("$h holds: $(ls -A "$h")")
report "${problems[@]+"${problems[@]}"}"

name="--uninstall leaves a folder the install did not make, and one that holds another file, and says so"
h=$(home)
dir=$h/had
mkdir -p "$dir" || exit 2
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install 1: exit $(cat "$out.status"), want 0")
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall 1: exit $(cat "$out.status"), want 0")
[ -d "$dir" ] || problems+=("$dir, which was there before the install, is gone")
grep -qF "left $dir: nothing shows this install made it" "$out" || problems+=("no line says $dir was left, and why")
dir=$h/made/bin
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
[ "$(cat "$out.status")" = 0 ] || problems+=("install 2: exit $(cat "$out.status"), want 0")
printf 'mine\n' > "$dir/notes"
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall 2: exit $(cat "$out.status"), want 0")
[ "$(cat "$dir/notes" 2> /dev/null)" = mine ] || problems+=("$dir/notes is gone or changed")
[ ! -e "$dir/cloudarq" ] || problems+=("$dir/cloudarq is still there")
grep -qF "left $dir, which the install made: it holds other files" "$out" || problems+=("no line says $dir was left, and why")
report "${problems[@]+"${problems[@]}"}"

name="a folder the install made, left because it held another file, is removed by a later --uninstall once it is empty"
h=$(home)
dir=$h/.local/bin
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
printf 'mine\n' > "$dir/notes"
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall 1: exit $(cat "$out.status"), want 0")
[ -d "$dir" ] || problems+=("uninstall 1: $dir, which held another file, is gone")
grep -qxF "left $dir, which the install made: it holds other files" "$out" || problems+=("uninstall 1: no line says $dir was left, and why")
rm -f "$dir/notes"
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall 2: exit $(cat "$out.status"), want 0")
[ ! -e "$h/.local" ] || problems+=("uninstall 2: $h/.local is still there, holding: $(cd "$h/.local" && find . | tr '\n' ' ')")
grep -qxF "removed the folder the install made: $h/.local/bin" "$out" || problems+=("uninstall 2: no line says $h/.local/bin was removed")
grep -qxF "removed the folder the install made: $h/.local" "$out" || problems+=("uninstall 2: no line says $h/.local was removed")
! grep -qF "nothing shows this install made it" "$out" || problems+=("uninstall 2: it says nothing shows the install made $dir")
[ -z "$(ls -A "$h")" ] || problems+=("$h holds: $(ls -A "$h")")
report "${problems[@]+"${problems[@]}"}"

# A user who may write a file whose mode says no one may, as root may,
# cannot show what a read-only startup file does; the case says so.
probe=$tmp/probe
: > "$probe" && chmod 444 "$probe" || exit 2
if (: >> "$probe") 2> /dev/null; then readonly_note="this user writes a file whose mode is 444"; else readonly_note=; fi

name="a startup file that cannot be written: the install says so in its own words, and --uninstall changes nothing, the binary included"
if [ -n "$readonly_note" ]; then
  skip "$readonly_note"
else
  dir=$tmp/bin.23
  h=$(home)
  mkdir -p "$h" && printf '# mine\n' > "$h/.bashrc" && chmod 444 "$h/.bashrc" || exit 2
  out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
  problems=()
  [ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
  [ "$(cat "$h/.bashrc")" = '# mine' ] || problems+=("$h/.bashrc was changed")
  ! grep -qi 'permission denied' "$out" || problems+=("install: the shell's own error reached the output: $(grep -i 'permission denied' "$out")")
  grep -qF "$h/.bashrc could not be written" "$out" || problems+=("install: no line says $h/.bashrc could not be written")
  chmod 644 "$h/.bashrc" && printf '# >>> cloudarq >>>\nexport PATH=%s:"$PATH"\n# <<< cloudarq <<<\n' "'$dir'" >> "$h/.bashrc" &&
    cp "$h/.bashrc" "$h.before" && chmod 444 "$h/.bashrc" || exit 2
  out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
  [ "$(cat "$out.status")" = 1 ] || problems+=("uninstall: exit $(cat "$out.status"), want 1")
  [ -x "$dir/cloudarq" ] || problems+=("uninstall: $dir/cloudarq was removed though $h/.bashrc could not be written")
  cmp -s "$h.before" "$h/.bashrc" || problems+=("uninstall: $h/.bashrc was changed")
  ! grep -qi 'permission denied' "$out" || problems+=("uninstall: the shell's own error reached the output: $(grep -i 'permission denied' "$out")")
  grep -qF "cannot write $h/.bashrc" "$out" || problems+=("uninstall: no line names $h/.bashrc as the file to fix")
  grep -qF "nothing was changed" "$out" || problems+=("uninstall: no line says nothing was changed")
  chmod 644 "$h/.bashrc"
  report "${problems[@]+"${problems[@]}"}"
fi

name="a ~/.bashrc that is a link, with no newline at its end, is the same link and the same bytes after install and uninstall"
dir=$tmp/bin.10
h=$(home)
mkdir -p "$h/dotfiles" && printf 'export EDITOR=vi' > "$h/dotfiles/bashrc" && cp "$h/dotfiles/bashrc" "$h.before" &&
  ln -s dotfiles/bashrc "$h/.bashrc" || exit 2
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
[ "$(blocks "$h/.bashrc")" = 1 ] || problems+=("$h/.bashrc holds $(blocks "$h/.bashrc") cloudarq blocks, want 1")
grep -qxF 'export EDITOR=vi' "$h/.bashrc" || problems+=("the block was joined to the file's last line")
out=$(install "$linuxrelease" "$dir" "$linux:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
[ -L "$h/.bashrc" ] || problems+=("$h/.bashrc is no longer a link")
cmp -s "$h.before" "$h/dotfiles/bashrc" || problems+=("$h/dotfiles/bashrc is not as it was: $(od -c "$h/dotfiles/bashrc" | tail -n 2 | tr '\n' ' ')")
report "${problems[@]+"${problems[@]}"}"

name="zsh: the block goes in ~/.zshrc, and --uninstall leaves no ~/.zshrc it did not find"
dir=$tmp/bin.11
h=$(home)
login=/bin/zsh
out=$(install "$release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
[ "$(blocks "$h/.zshrc")" = 1 ] || problems+=("$h/.zshrc holds $(blocks "$h/.zshrc") cloudarq blocks, want 1")
[ ! -e "$h/.bashrc" ] || problems+=("it wrote $h/.bashrc for zsh")
found=$(HOME=$h PATH=/usr/bin:/bin "$sh" -c '. "$HOME/.zshrc"; command -v cloudarq')
[ "$found" = "$dir/cloudarq" ] || problems+=("a shell reading $h/.zshrc finds cloudarq at '$found'")
out=$(install "$release" "$dir" "$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
[ ! -e "$h/.zshrc" ] || problems+=("$h/.zshrc is still there, holding: $(cat "$h/.zshrc")")
login=/bin/bash
report "${problems[@]+"${problems[@]}"}"

name="zsh: a ~/.zshrc that is a link to no file is never removed, and keeps no block after --uninstall"
dir=$tmp/bin.19
h=$(home)
login=/bin/zsh
mkdir -p "$h/dotfiles" && ln -s dotfiles/zshrc "$h/.zshrc" || exit 2
out=$(install "$release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
[ "$(blocks "$h/.zshrc")" = 1 ] || problems+=("$h/.zshrc holds $(blocks "$h/.zshrc") cloudarq blocks, want 1")
! grep -qF '(file made)' "$h/.zshrc" 2> /dev/null || problems+=("the block says it made $h/.zshrc, which is a link")
out=$(install "$release" "$dir" "$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
[ -L "$h/.zshrc" ] || problems+=("$h/.zshrc is no longer a link")
[ "$(readlink "$h/.zshrc" 2> /dev/null)" = dotfiles/zshrc ] || problems+=("$h/.zshrc points to '$(readlink "$h/.zshrc" 2> /dev/null)', want dotfiles/zshrc")
[ "$(blocks "$h/dotfiles/zshrc")" = 0 ] || problems+=("$h/dotfiles/zshrc still holds a cloudarq block")
login=/bin/bash
report "${problems[@]+"${problems[@]}"}"

name="fish: the block goes in conf.d/cloudarq.fish, and --uninstall removes that file"
dir=$tmp/bin.12
h=$(home)
login=/usr/local/bin/fish
fishrc=$h/.config/fish/conf.d/cloudarq.fish
out=$(install "$release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
[ "$(blocks "$fishrc")" = 1 ] || problems+=("$fishrc holds $(blocks "$fishrc") cloudarq blocks, want 1")
grep -qxF "set -gx PATH '$dir' \$PATH" "$fishrc" || problems+=("$fishrc has no fish line for $dir: $(cat "$fishrc" 2> /dev/null)")
out=$(install "$release" "$dir" "$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
[ ! -e "$fishrc" ] || problems+=("$fishrc is still there")
login=/bin/bash
report "${problems[@]+"${problems[@]}"}"

# fish reads \' as a quote and \\ as one backslash inside a single-quoted
# word, so a folder's name is written with those two escaped and nothing
# else; fish is not run here, the line's bytes are read.
for n in 1 2; do
  case $n in
    1) dir="$tmp/fish's "'\'" bin" want="set -gx PATH '$tmp/fish"'\'"'s "'\\'" bin' "'$PATH' ;;
    2) dir="$tmp/fish "'$x\' want="set -gx PATH '$tmp/fish "'$x\\'"' "'$PATH' ;;
  esac
  name="fish: a folder named '${dir##*/}' is written as one single-quoted fish word"
  h=$(home)
  login=/usr/local/bin/fish
  fishrc=$h/.config/fish/conf.d/cloudarq.fish
  out=$(install "$release" "$dir" "$PATH")
  problems=()
  [ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
  grep -qxF "$want" "$fishrc" 2> /dev/null || problems+=("$fishrc has no line '$want': $(cat "$fishrc" 2> /dev/null)")
  login=/bin/bash
  report "${problems[@]+"${problems[@]}"}"
done

name="--uninstall run with ZDOTDIR and XDG_CONFIG_HOME set, after an install run without them, takes the blocks off ~/.zshrc and ~/.config/fish"
dir=$tmp/bin.22
h=$(home)
mkdir -p "$h/zdot" "$h/xdg" && printf '# z\n' > "$h/.zshrc" && cp "$h/.zshrc" "$h.before" && printf '# mine\n' > "$h/zdot/.zshrc" || exit 2
login=/bin/zsh
out=$(install "$release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("zsh install: exit $(cat "$out.status"), want 0")
[ "$(blocks "$h/.zshrc")" = 1 ] || problems+=("$h/.zshrc holds $(blocks "$h/.zshrc") cloudarq blocks, want 1")
login=/usr/local/bin/fish
out=$(install "$release" "$dir" "$PATH")
[ "$(cat "$out.status")" = 0 ] || problems+=("fish install: exit $(cat "$out.status"), want 0")
[ -e "$h/.config/fish/conf.d/cloudarq.fish" ] || problems+=("no $h/.config/fish/conf.d/cloudarq.fish")
export ZDOTDIR=$h/zdot XDG_CONFIG_HOME=$h/xdg
out=$(install "$release" "$dir" "$PATH" --uninstall)
unset ZDOTDIR XDG_CONFIG_HOME
login=/bin/bash
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
cmp -s "$h.before" "$h/.zshrc" || problems+=("$h/.zshrc is not as it was: $(diff "$h.before" "$h/.zshrc" | tr '\n' ' ')")
[ ! -e "$h/.config/fish/conf.d/cloudarq.fish" ] || problems+=("$h/.config/fish/conf.d/cloudarq.fish is still there")
[ "$(cat "$h/zdot/.zshrc")" = '# mine' ] || problems+=("$h/zdot/.zshrc was changed")
report "${problems[@]+"${problems[@]}"}"

name="bash on macOS: the block goes in ~/.bash_profile"
dir=$tmp/bin.13
h=$(home)
out=$(install "$macrelease" "$dir" "$mac:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
[ "$(blocks "$h/.bash_profile")" = 1 ] || problems+=("$h/.bash_profile holds $(blocks "$h/.bash_profile") cloudarq blocks, want 1")
[ ! -e "$h/.bashrc" ] || problems+=("it wrote $h/.bashrc on macOS")
report "${problems[@]+"${problems[@]}"}"

name="bash on macOS with only ~/.profile: the block goes in ~/.profile, a login bash still reads it, and --uninstall leaves it as it was"
dir=$tmp/bin.16
h=$(home)
mkdir -p "$h" && printf 'export MYVAR=mine\n' > "$h/.profile" && cp "$h/.profile" "$h.before" || exit 2
out=$(install "$macrelease" "$dir" "$mac:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
[ ! -e "$h/.bash_profile" ] || problems+=("it made $h/.bash_profile, which stops a login bash reading $h/.profile")
[ "$(blocks "$h/.profile")" = 1 ] || problems+=("$h/.profile holds $(blocks "$h/.profile") cloudarq blocks, want 1")
grep -qF "added $dir to PATH in $h/.profile" "$out" || problems+=("no line names $h/.profile as the file changed")
seen=$(env -i HOME="$h" PATH=/usr/bin:/bin /bin/bash -l -c 'printf "%s\n" "${MYVAR:-}"; command -v cloudarq' 2> /dev/null | tr '\n' ' ')
[ "$seen" = "mine $dir/cloudarq " ] || problems+=("a login bash sees MYVAR and cloudarq as '$seen', want 'mine $dir/cloudarq '")
out=$(install "$macrelease" "$dir" "$mac:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
cmp -s "$h.before" "$h/.profile" || problems+=("$h/.profile is not as it was: $(diff "$h.before" "$h/.profile" | tr '\n' ' ')")
[ ! -e "$h/.bash_profile" ] || problems+=("$h/.bash_profile is there after the uninstall")
report "${problems[@]+"${problems[@]}"}"

name="bash on macOS with ~/.bash_login and ~/.profile: the block goes in ~/.bash_login, the one a login bash reads"
dir=$tmp/bin.17
h=$(home)
mkdir -p "$h" && printf '# login\n' > "$h/.bash_login" && printf '# profile\n' > "$h/.profile" || exit 2
out=$(install "$macrelease" "$dir" "$mac:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("install: exit $(cat "$out.status"), want 0")
[ ! -e "$h/.bash_profile" ] || problems+=("it made $h/.bash_profile")
[ "$(blocks "$h/.bash_login")" = 1 ] || problems+=("$h/.bash_login holds $(blocks "$h/.bash_login") cloudarq blocks, want 1")
[ "$(cat "$h/.profile")" = '# profile' ] || problems+=("$h/.profile was changed")
out=$(install "$macrelease" "$dir" "$mac:$PATH" --uninstall)
[ "$(cat "$out.status")" = 0 ] || problems+=("uninstall: exit $(cat "$out.status"), want 0")
[ "$(cat "$h/.bash_login")" = '# login' ] || problems+=("$h/.bash_login is not as it was: $(cat "$h/.bash_login")")
report "${problems[@]+"${problems[@]}"}"

name="a folder whose name holds a space and a quote is put on PATH as one folder"
dir="$tmp/it's a bin"
h=$(home)
out=$(install "$linuxrelease" "$dir" "$linux:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
found=$(HOME=$h PATH=/usr/bin:/bin "$sh" -c '. "$HOME/.bashrc"; command -v cloudarq')
[ "$found" = "$dir/cloudarq" ] || problems+=("a shell reading $h/.bashrc finds cloudarq at '$found', want $dir/cloudarq")
report "${problems[@]+"${problems[@]}"}"

name="another shell changes no file, says why, and gives the line"
dir=$tmp/bin.14
h=$(home)
login=/bin/tcsh
out=$(install "$release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
[ -z "$(ls -A "$h")" ] || problems+=("$h holds: $(ls -A "$h")")
grep -qF "Your login shell is tcsh" "$out" || problems+=("no line says why no file was changed")
grep -qF "export PATH='$dir':\"\$PATH\"" "$out" || problems+=("no line puts $dir on PATH")
login=/bin/bash
report "${problems[@]+"${problems[@]}"}"

name="CLOUDARQ_NO_MODIFY_PATH=1 changes no file and gives the line"
dir=$tmp/bin.15
h=$(home)
mkdir -p "$h" && printf '# mine\n' > "$h/.bashrc"
export CLOUDARQ_NO_MODIFY_PATH=1
out=$(install "$release" "$dir" "$PATH")
unset CLOUDARQ_NO_MODIFY_PATH
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
[ "$(cat "$h/.bashrc")" = '# mine' ] || problems+=("$h/.bashrc was changed")
[ "$(ls -A "$h")" = .bashrc ] || problems+=("$h holds: $(ls -A "$h")")
grep -qF "export PATH='$dir':\"\$PATH\"" "$out" || problems+=("no line puts $dir on PATH")
report "${problems[@]+"${problems[@]}"}"

name="a folder already on PATH changes no file and gets no PATH line"
dir=$tmp/bin.2
h=$(home)
out=$(install "$release" "$dir" "$dir:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
! grep -qF 'export PATH=' "$out" || problems+=("it printed a PATH line for a folder on PATH")
[ -z "$(ls -A "$h")" ] || problems+=("$h holds: $(ls -A "$h")")
report "${problems[@]+"${problems[@]}"}"

name="a second run replaces the binary the first one installed"
dir=$tmp/bin.3
mkdir -p "$dir" && printf 'an older cloudarq\n' > "$dir/cloudarq" && chmod 755 "$dir/cloudarq"
out=$(install "$release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
cmp -s "$release/$file" "$dir/cloudarq" || problems+=("$dir/cloudarq is still the older file")
report "${problems[@]+"${problems[@]}"}"

name="a binary whose SHA-256 is not the one SHA256SUMS names stops it, and nothing is installed"
dir=$tmp/bin.4
out=$(install "$tampered" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 1 ] || problems+=("exit $(cat "$out.status"), want 1")
grep -qF "the SHA-256 of $file is" "$out" || problems+=("no line names the mismatch")
grep -qF "nothing was installed" "$out" || problems+=("no line says nothing was installed")
[ ! -e "$dir" ] || [ -z "$(ls -A "$dir")" ] || problems+=("$dir holds: $(ls -A "$dir")")
report "${problems[@]+"${problems[@]}"}"

name="a SHA256SUMS that names no binary for this machine stops it, and nothing is installed"
dir=$tmp/bin.5
out=$(install "$unnamed" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 1 ] || problems+=("exit $(cat "$out.status"), want 1")
grep -qF "names no $file; nothing was installed" "$out" || problems+=("no line says SHA256SUMS names no $file")
[ ! -e "$dir" ] || [ -z "$(ls -A "$dir")" ] || problems+=("$dir holds: $(ls -A "$dir")")
report "${problems[@]+"${problems[@]}"}"

name="a SHA256SUMS that names the binary twice stops it, and nothing is installed"
dir=$tmp/bin.9
out=$(install "$twice" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 1 ] || problems+=("exit $(cat "$out.status"), want 1")
grep -qF "names $file 2 times, not once; nothing was installed" "$out" || problems+=("no line says SHA256SUMS names $file 2 times")
[ ! -e "$dir" ] || [ -z "$(ls -A "$dir")" ] || problems+=("$dir holds: $(ls -A "$dir")")
report "${problems[@]+"${problems[@]}"}"

name="an address that is not https is refused, and nothing is installed"
dir=$tmp/bin.6
out=$(install "http://example.invalid/release" "$dir" "$PATH")
problems=()
[ "$(cat "$out.status")" = 1 ] || problems+=("exit $(cat "$out.status"), want 1")
grep -qF "is not an https address or a folder" "$out" || problems+=("no line refuses the address")
[ ! -e "$dir" ] || problems+=("$dir was made")
report "${problems[@]+"${problems[@]}"}"

name="an older cloudarq earlier on PATH than the folder is named as the one that runs"
dir=$tmp/bin.7
old=$tmp/old
mkdir -p "$old" && printf '#!/bin/sh\necho cloudarq 0.5.0\n' > "$old/cloudarq" && chmod 755 "$old/cloudarq"
out=$(install "$release" "$dir" "$old:$dir:$PATH")
problems=()
[ "$(cat "$out.status")" = 0 ] || problems+=("exit $(cat "$out.status"), want 0")
cmp -s "$release/$file" "$dir/cloudarq" || problems+=("$dir/cloudarq is not the release's $file")
grep -qF "$old/cloudarq comes before $dir on your PATH" "$out" || problems+=("no line names $old/cloudarq as the one that runs")
report "${problems[@]+"${problems[@]}"}"

name="with no curl it stops and says so, and fetches nothing another way"
dir=$tmp/bin.8
tools=$tmp/tools
mkdir -p "$tools"
# The system's own tools, from where the system keeps them.
for t in uname mktemp rm; do
  ln -s "$(PATH=/usr/bin:/bin command -v "$t")" "$tools/$t" || { echo "install_test: no $t in /usr/bin or /bin" >&2; exit 2; }
done
printf '#!/bin/sh\n: > "%s/wget.ran"\nexit 1\n' "$tmp" > "$tools/wget" && chmod 755 "$tools/wget"
out=$(install "https://example.invalid/release" "$dir" "$tools")
problems=()
[ "$(cat "$out.status")" = 1 ] || problems+=("exit $(cat "$out.status"), want 1")
grep -qF "curl is not here" "$out" || problems+=("no line says curl is not here")
[ ! -e "$tmp/wget.ran" ] || problems+=("it ran wget")
[ ! -e "$dir" ] || problems+=("$dir was made")
report "${problems[@]+"${problems[@]}"}"

echo
notrun=
[ "$skipped" = 0 ] || notrun="; $skipped not run on this machine, named above"
if [ "$wrong" -gt 0 ]; then
  echo "$wrong of $cases cases wrong$notrun"
  exit 1
fi
echo "$cases cases, each as expected$notrun"
