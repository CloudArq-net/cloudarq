"""wheels.py writes the wheels pip installs the cloudarq command line from.

  python3 -I scripts/pypi/wheels.py <VERSION> <release folder> <out folder>

The release folder is what make release wrote (dist/release/<VERSION>):
the six command lines, cloudarq_<os>_<arch>[.exe], and SHA256SUMS. Each
wheel holds one of them, byte for byte, as the one script it installs, so
pip install cloudarq puts on PATH the same checked binary the one-line
install does, and cloudarq --version says the release. Nothing in a wheel
is Python: pip copies the binary to the environment's bin (Scripts on
Windows) and that is all it installs.

Before it writes anything, it checks each binary's SHA-256 against
SHA256SUMS, and that each binary is built for the platform its name says:
a 64-bit Mach-O, ELF or PE file for that processor. A wheel is tagged for
the platforms pip installs it on: macOS from the least version the binary
names (LC_BUILD_VERSION), any Linux with glibc 2.17 or later or with musl
1.1 or later (the binary must be static, with no program interpreter), and
Windows. Two runs write the same bytes.

VERSION is a release's, v1.2.3, which becomes 1.2.3; or a rehearsal's, as
git describe gives it, v1.2.3-4-gabcdef0, which becomes 1.2.3.post4+gabcdef0,
a local version PyPI refuses, so a rehearsal's wheels can never be
published. Any other is refused.

Exit status: 0 the six wheels are written; 1 the release folder fails a
check, naming the file, and no wheel is written; 2 it could not run (the
arguments, or an out folder that already exists).
"""

import base64
import hashlib
import io
import os
import re
import struct
import sys
import tempfile
import zipfile

NAME = "cloudarq"

# os_arch of each command line, its file name's suffix, and the name pip
# installs it as.
TARGETS = [
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "arm64"),
    ("linux", "amd64"),
    ("windows", "arm64"),
    ("windows", "amd64"),
]

# A zip entry's time when the wheel is written, fixed so two runs agree.
STAMP = (1980, 1, 1, 0, 0, 0)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DESCRIPTION = """\
# cloudarq

CloudArq reads an AWS IAM role's trust policy, a Microsoft Entra
application's federated identity credentials and a Google Cloud workload
identity pool, and prints who can assume or sign in through them. It works
offline: the command reads nothing but the file it is given.

This package installs the `cloudarq` command line of release v{version}:
the same binary, byte for byte, that the release on GitHub carries and the
one-line install puts on PATH. It holds no Python.

    pip install cloudarq
    cloudarq --version

The release's own files, their SHA256SUMS and the attestation of where they
were built: https://github.com/CloudArq-net/cloudarq/releases/tag/v{tag}
"""


class Refused(Exception):
    """A release folder that fails a check: exit 1."""


def die(message):
    print("wheels: " + message, file=sys.stderr)
    sys.exit(2)


def pep440(version):
    """The Python version a release's version is published as."""
    number = r"(0|[1-9][0-9]*)"
    m = re.fullmatch(r"v%s\.%s\.%s" % (number, number, number), version)
    if m:
        return "%s.%s.%s" % m.groups()
    m = re.fullmatch(r"v%s\.%s\.%s-([1-9][0-9]*)-g([0-9a-f]{7,40})" % (number, number, number), version)
    if m:
        return "%s.%s.%s.post%s+g%s" % m.groups()
    return None


def sums(folder):
    """SHA256SUMS of the release folder, by file name."""
    path = os.path.join(folder, "SHA256SUMS")
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise Refused("SHA256SUMS: %s" % e.strerror)
    named = {}
    for line in lines:
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line)
        if not m:
            raise Refused("SHA256SUMS holds a line that is not a sum and a name: %r" % line)
        named[m.group(2)] = m.group(1)
    return named


def macho(data, file, cpu):
    """The macOS platform tag of a 64-bit Mach-O file for cpu."""
    cpus = {"arm64": 0x0100000C, "x86_64": 0x01000007}
    if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
        raise Refused("%s is not a 64-bit Mach-O file, the form of a macOS binary" % file)
    cputype, _, _, ncmds = struct.unpack_from("<iiII", data, 4)
    if cputype != cpus[cpu]:
        raise Refused("%s is a Mach-O file for CPU type %#x, not for %s" % (file, cputype & 0xFFFFFFFF, cpu))
    off = 32
    minos = None
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, size = struct.unpack_from("<II", data, off)
        if cmd == 0x32 and off + 16 <= len(data):  # LC_BUILD_VERSION
            platform, minos = struct.unpack_from("<II", data, off + 8)
            if platform != 1:
                raise Refused("%s is built for Apple platform %d, not macOS" % (file, platform))
            break
        if cmd == 0x24 and off + 12 <= len(data):  # LC_VERSION_MIN_MACOSX
            minos = struct.unpack_from("<I", data, off + 8)[0]
            break
        if size < 8:
            break
        off += size
    if minos is None:
        raise Refused("%s names no least macOS version (no LC_BUILD_VERSION)" % file)
    major, minor = minos >> 16, (minos >> 8) & 0xFF
    if major >= 11:
        return "macosx_%d_0_%s" % (major, cpu)
    return "macosx_10_%d_%s" % (minor, cpu)


def elf(data, file, cpu):
    """The Linux platform tags of a static 64-bit ELF file for cpu."""
    machines = {"aarch64": 183, "x86_64": 62}
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise Refused("%s is not a 64-bit little-endian ELF file, the form of a Linux binary" % file)
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != machines[cpu]:
        raise Refused("%s is an ELF file for machine %d, not for %s" % (file, machine, cpu))
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        at = phoff + i * phentsize
        if at + 4 > len(data):
            raise Refused("%s has a program header past its end" % file)
        if struct.unpack_from("<I", data, at)[0] == 3:  # PT_INTERP
            raise Refused("%s names a program interpreter, so it is not static and does not run on every Linux" % file)
    return "manylinux_2_17_{0}.manylinux2014_{0}.musllinux_1_1_{0}".format(cpu)


def pe(data, file, cpu):
    """The Windows platform tag of a PE file for cpu."""
    machines = {"arm64": 0xAA64, "amd64": 0x8664}
    if len(data) < 64 or data[:2] != b"MZ":
        raise Refused("%s is not a PE file, the form of a Windows binary" % file)
    at = struct.unpack_from("<I", data, 0x3C)[0]
    if at + 6 > len(data) or data[at:at + 4] != b"PE\0\0":
        raise Refused("%s is not a PE file, the form of a Windows binary" % file)
    machine = struct.unpack_from("<H", data, at + 4)[0]
    if machine != machines[cpu]:
        raise Refused("%s is a PE file for machine %#x, not for %s" % (file, machine, cpu))
    return "win_" + cpu


def platform_tags(os_name, arch, data, file):
    if os_name == "darwin":
        return macho(data, file, {"arm64": "arm64", "amd64": "x86_64"}[arch])
    if os_name == "linux":
        return elf(data, file, {"arm64": "aarch64", "amd64": "x86_64"}[arch])
    return pe(data, file, arch)


def record_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def wheel(version, tag, platforms, binary, exe, licences):
    """The bytes of one wheel."""
    data_dir = "%s-%s.data" % (NAME, version)
    info = "%s-%s.dist-info" % (NAME, version)
    metadata = [
        "Metadata-Version: 2.4",
        "Name: " + NAME,
        "Version: " + version,
        "Summary: Who can assume an AWS role or sign in through an Entra or Google Cloud federation, read offline",
        "Project-URL: Homepage, https://cloudarq.net",
        "Project-URL: Source, https://github.com/CloudArq-net/cloudarq",
        "Project-URL: Release, https://github.com/CloudArq-net/cloudarq/releases/tag/" + tag,
        "License-Expression: FSL-1.1-ALv2",
    ]
    metadata += ["License-File: " + name for name, _ in licences]
    metadata += ["Description-Content-Type: text/markdown"]
    body = DESCRIPTION.format(version=version, tag=tag[1:])
    files = [
        ("%s/scripts/%s" % (data_dir, exe), binary, 0o755),
        ("%s/METADATA" % info, ("\n".join(metadata) + "\n\n" + body).encode(), 0o644),
        ("%s/WHEEL" % info, ("\n".join(
            ["Wheel-Version: 1.0", "Generator: cloudarq scripts/pypi/wheels.py", "Root-Is-Purelib: false"]
            + ["Tag: py3-none-" + p for p in platforms.split(".")]) + "\n").encode(), 0o644),
    ]
    files += [("%s/licenses/%s" % (info, name), text, 0o644) for name, text in licences]
    record = "".join("%s,%s,%d\n" % (path, record_hash(data), len(data)) for path, data, _ in files)
    record += "%s/RECORD,,\n" % info
    files.append(("%s/RECORD" % info, record.encode(), 0o644))

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data, mode in files:
            entry = zipfile.ZipInfo(path, STAMP)
            entry.create_system = 3  # Unix, so pip reads the mode
            entry.external_attr = (0o100000 | mode) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(entry, data, compresslevel=9)
    return out.getvalue()


def main(argv):
    if len(argv) != 4:
        die("usage: wheels.py <VERSION> <release folder> <out folder>")
    tag, release, out = argv[1:]
    version = pep440(tag)
    if version is None:
        die("VERSION %r is neither a release's (v1.2.3) nor a rehearsal's as git describe gives it (v1.2.3-4-gabcdef0)" % tag)
    if os.path.lexists(out):
        die("the out folder %s already exists" % out)
    if not os.path.isdir(release):
        die("%s is not a folder" % release)

    licences = []
    for name in ("LICENSE", "NOTICE"):
        with open(os.path.join(ROOT, name), "rb") as f:
            licences.append((name, f.read()))

    try:
        named = sums(release)
        built = []
        for os_name, arch in TARGETS:
            exe = NAME + (".exe" if os_name == "windows" else "")
            file = "%s_%s_%s%s" % (NAME, os_name, arch, ".exe" if os_name == "windows" else "")
            if file not in named:
                raise Refused("SHA256SUMS names no %s" % file)
            try:
                with open(os.path.join(release, file), "rb") as f:
                    data = f.read()
            except OSError as e:
                raise Refused("%s: %s" % (file, e.strerror))
            got = hashlib.sha256(data).hexdigest()
            if got != named[file]:
                raise Refused("the SHA-256 of %s is %s, and SHA256SUMS says %s" % (file, got, named[file]))
            platforms = platform_tags(os_name, arch, data, file)
            name = "%s-%s-py3-none-%s.whl" % (NAME, version, platforms)
            built.append((name, file, wheel(version, tag, platforms, data, exe, licences)))
    except Refused as e:
        print("wheels: refused: %s; no wheel was written" % e, file=sys.stderr)
        return 1

    parent = os.path.dirname(os.path.abspath(out))
    work = tempfile.mkdtemp(prefix=".wheels.", dir=parent)
    for name, _, data in built:
        with open(os.path.join(work, name), "wb") as f:
            f.write(data)
    os.rename(work, out)
    os.chmod(out, 0o755)
    for name, file, data in built:
        print("%s  %s  (%s)" % (hashlib.sha256(data).hexdigest(), name, file))
    print("wheels: 6 wheels of %s %s in %s" % (NAME, version, out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
