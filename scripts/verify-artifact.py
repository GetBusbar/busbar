#!/usr/bin/env python3
"""verify-artifact - ONE verifier, run once per shipped artifact, checking EVERY contract row.

WHAT THIS EXISTS FOR.

busbar 1.5.3 shipped four unix binaries. Three embedded the plugin release public key and one --
busbar-aarch64-unknown-linux-gnu -- did not, so on ARM Linux every correctly-signed first-party
plugin was refused. It was not a 1.5.3 regression: 1.5.1 and 1.5.2 shipped the same broken leg. It
was one matrix leg that never had the property, unexercised until somebody ran a signed plugin on a
Graviton box.

Three structural faults let that happen, and this file exists to close the second and third:

  1. TWO BUILD PATHS PRODUCED ONE RELEASE. Closed in .github/workflows/build-artifact.yml: one
     reusable workflow, one build step, one env block, every target native.
  2. EVERY PROPERTY WAS ASSERTED ON THE INPUT, NEVER ON THE OUTPUT. Setting an env var on a build
     step says the key was INTENDED to be embedded. `option_env!` is a compile-time read that fails
     silently to `None`, so only reading the shipped bytes says whether it WAS. Every row below is
     an assertion about an artifact that was downloaded from the release, never about the build
     that made it.
  3. THE PRODUCED SET AND THE VERIFIED SET WERE NEVER COMPARED. Closed in release.yml, whose
     `verify-artifact` matrix is enumerated from the SAME `targets` job that produced the build
     matrix, and whose `verify-set-equality` job fails if the two sets differ in either direction.

THE ROWS ARE DATA, IN release/artifact-contract.json, AND THIS FILE IMPLEMENTS THEM.

Adding a property is one row there plus one function here. It then applies to every target
automatically -- there is no per-target list a platform can be forgotten from, which is exactly how
the aarch64 leg went three releases without a key. `_assert_contract_is_whole` enforces SET EQUALITY
between the declared ids and the implemented checks in BOTH directions: a row with no
implementation is a hard failure rather than a silently-skipped property, and an implementation
with no row is a check nobody can see.

THERE IS NO SKIP, NO WAIVER AND NO EXCEPTION LIST. A row either applies to a target (via the row's
`applies_when`, matched against that target's own declaration in release/release-targets.json) or it
does not. `--rows` restricts a run to named rows for local diagnosis: it reports the verdict PARTIAL and
exits 2, never 0, so a partial run can never be mistaken for a green one and cannot be wired into
CI as a pass.

Usage:
    scripts/verify-artifact.py --archive busbar-aarch64-unknown-linux-gnu.tar.gz \\
        --target aarch64-unknown-linux-gnu --version 1.5.4 --pubkey <64 hex> \\
        --evidence ./evidence --plugin ./busbar-store-sqlite-1.0.4-....tar.gz \\
        --repo GetBusbar/busbar --repo-root .

Exit codes: 0 every applicable row passed | 1 at least one row failed | 2 PARTIAL (--rows).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_TARGETS = os.path.join(ROOT, "release", "release-targets.json")
DEFAULT_CONTRACT = os.path.join(ROOT, "release", "artifact-contract.json")

# Below any real busbar archive by a wide margin and far above a header-only or empty upload.
MIN_ARCHIVE_BYTES = 1024 * 1024


class RowFailure(Exception):
    """A contract row was not satisfied. The message is the operator-facing explanation."""


# =================================================================================================
# BINARY HEADER PARSING
#
# Parsed out of the ELF / Mach-O / PE headers directly rather than shelling out to `file`, `ldd`,
# `otool` or `dumpbin`. One implementation that behaves identically on all three runner operating
# systems, and -- the part that matters for this contract -- it reads the artifact's OWN bytes, so
# the aarch64 asset is checked for aarch64 content even when the checking runner is x86_64. A tool
# that only executes the binary can never notice an asset carrying the wrong architecture.
# =================================================================================================

_ELF_MACHINE = {0x3E: "x86_64", 0xB7: "aarch64"}
_MACHO_CPU = {0x01000007: "x86_64", 0x0100000C: "aarch64"}
_PE_MACHINE = {0x8664: "x86_64", 0xAA64: "aarch64"}


def _read_elf(data: bytes):
    """(arch, linkage) for a 64-bit little-endian ELF."""
    if data[4] != 2 or data[5] != 1:
        raise RowFailure("ELF is not 64-bit little-endian (ei_class=%d ei_data=%d)" % (data[4], data[5]))
    (machine,) = struct.unpack_from("<H", data, 18)
    arch = _ELF_MACHINE.get(machine, "unknown(e_machine=0x%x)" % machine)
    (phoff,) = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    # PT_INTERP (3) names the dynamic loader. Its ABSENCE is what "statically linked" means on ELF.
    # Every shipped binary is dynamic (W17): a static binary cannot dlopen a dropped-in plugin.
    interp = any(
        struct.unpack_from("<I", data, phoff + i * phentsize)[0] == 3 for i in range(phnum)
    )
    return arch, ("dynamic" if interp else "static")


def _read_macho(data: bytes):
    """(arch, linkage) for a 64-bit Mach-O. Fat/universal binaries are refused on purpose."""
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic in (0xCAFEBABE, 0xBEBAFECA):
        raise RowFailure(
            "the binary is a FAT/universal Mach-O. busbar ships one single-architecture binary per "
            "target so the asset name and the bytes agree; a fat binary makes the aarch64 asset and "
            "the x86_64 asset indistinguishable, which is the confusion this row exists to prevent."
        )
    if magic != 0xFEEDFACF:
        raise RowFailure("not a 64-bit Mach-O (magic=0x%08x)" % magic)
    (cputype,) = struct.unpack_from("<i", data, 4)
    arch = _MACHO_CPU.get(cputype & 0xFFFFFFFF, "unknown(cputype=0x%x)" % (cputype & 0xFFFFFFFF))
    (ncmds,) = struct.unpack_from("<I", data, 16)
    off, dylib = 32, False
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize == 0:
            break
        if cmd == 0x0C:  # LC_LOAD_DYLIB
            dylib = True
            break
        off += cmdsize
    return arch, ("dynamic" if dylib else "static")


def _read_pe(data: bytes):
    """(arch, linkage) for a PE/COFF image."""
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise RowFailure("MZ header present but no PE signature at e_lfanew=0x%x" % e_lfanew)
    (machine,) = struct.unpack_from("<H", data, e_lfanew + 4)
    arch = _PE_MACHINE.get(machine, "unknown(machine=0x%x)" % machine)
    opt = e_lfanew + 24
    (opt_magic,) = struct.unpack_from("<H", data, opt)
    # Data directories start after the optional header's fixed part: 112 bytes for PE32+ (0x20b),
    # 96 for PE32. Entry 1 is the import table; a linked-against-nothing image has RVA 0.
    dd = opt + (112 if opt_magic == 0x20B else 96)
    (import_rva,) = struct.unpack_from("<I", data, dd + 8)
    return arch, ("dynamic" if import_rva else "static")


def read_binary_identity(path: str):
    """(format, arch, linkage) of an executable, from its own header bytes."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] == b"\x7fELF":
        return ("elf",) + _read_elf(data)
    if data[:2] == b"MZ":
        return ("pe",) + _read_pe(data)
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] in (
        0xFEEDFACF, 0xCAFEBABE, 0xBEBAFECA
    ):
        return ("macho",) + _read_macho(data)
    raise RowFailure("unrecognised object format (first 4 bytes: %r)" % data[:4])


# ── RUNTIME DEPENDENCIES (W17) ──────────────────────────────────────────────────────────────────
# What the binary asks the OS loader for, read from its own headers. Three small parsers rather than
# `ldd` / `otool -L` / `dumpbin`, for the reason `read_binary_identity` gives: one implementation,
# any verifier host, and the artifact's own claim about itself rather than a tool's reading of it.


def _cstr(data: bytes, off: int) -> str:
    end = data.index(b"\0", off)
    return data[off:end].decode("utf-8", "replace")


def _elf_deps(data: bytes):
    """(DT_NEEDED names, GLIBC_x.y versions required) of a 64-bit little-endian ELF.

    Read through the SECTION headers (.dynamic, SHT_GNU_verneed and the string tables they link
    to), which every linker writes and `strip` keeps. An image with none is refused rather than
    read as "needs nothing": absence of evidence is not a pass."""
    (shoff,) = struct.unpack_from("<Q", data, 40)
    shentsize, shnum = struct.unpack_from("<HH", data, 58)
    if not shoff or not shnum:
        raise RowFailure("the ELF has no section headers, so its runtime dependencies cannot be read")
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    needed, versions = [], set()
    for (_n, typ, _f, _a, off, size, link, info, _al, entsize) in secs:
        stroff = secs[link][4]
        if typ == 6:  # SHT_DYNAMIC
            for k in range(size // (entsize or 16)):
                tag, val = struct.unpack_from("<qQ", data, off + k * (entsize or 16))
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    needed.append(_cstr(data, stroff + val))
        elif typ == 0x6FFFFFFE:  # SHT_GNU_verneed
            vn = off
            for _ in range(info):
                _ver, cnt, _file, aux, nxt = struct.unpack_from("<HHIII", data, vn)
                va = vn + aux
                for _ in range(cnt):
                    _h, _fl, _o, name, vnext = struct.unpack_from("<IHHII", data, va)
                    versions.add(_cstr(data, stroff + name))
                    if not vnext:
                        break
                    va += vnext
                if not nxt:
                    break
                vn += nxt
    # A GLIBC_ABI_ version names a loader feature, not a release (DT_RELR needs glibc 2.36 or a
    # backport), so the numeric floor below cannot judge it. No shipped target may require one.
    markers = sorted(v for v in versions if v.startswith("GLIBC_ABI_"))
    if markers:
        raise RowFailure("the ELF requires the loader feature(s) %s, which the glibc floor every "
                         "target declares does not provide" % ", ".join(markers))
    glibc = sorted(
        {v for v in versions if re.fullmatch(r"GLIBC_\d+(\.\d+)*", v)},
        key=lambda v: tuple(int(x) for x in v[6:].split(".")),
    )
    return needed, glibc


def _macho_deps(data: bytes) -> list:
    """Every dylib a thin 64-bit Mach-O loads (LC_LOAD_DYLIB and its weak/reexport/lazy/upward kin)."""
    (ncmds,) = struct.unpack_from("<I", data, 16)
    kinds = {0x0C, 0x80000018, 0x8000001F, 0x20, 0x80000023}
    off, out = 32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize == 0:
            break
        if cmd in kinds:
            (name_off,) = struct.unpack_from("<I", data, off + 8)
            out.append(_cstr(data, off + name_off))
        off += cmdsize
    return out


def _pe_deps(data: bytes) -> list:
    """Every DLL a PE image imports, eagerly (data directory 1) or delay-loaded (directory 13)."""
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    nsec, = struct.unpack_from("<H", data, e_lfanew + 6)
    optsize, = struct.unpack_from("<H", data, e_lfanew + 20)
    opt = e_lfanew + 24
    (opt_magic,) = struct.unpack_from("<H", data, opt)
    dd = opt + (112 if opt_magic == 0x20B else 96)
    sections = [struct.unpack_from("<IIII", data, opt + optsize + i * 40 + 8)[:4] for i in range(nsec)]

    def at(rva: int) -> int:
        for vsize, vaddr, rawsize, rawptr in sections:
            if vaddr <= rva < vaddr + max(vsize, rawsize):
                return rawptr + (rva - vaddr)
        raise RowFailure("PE import RVA 0x%x lies in no section" % rva)

    out = []
    imp_rva, _ = struct.unpack_from("<II", data, dd + 8)
    if imp_rva:
        d = at(imp_rva)
        while True:
            oft, _ts, _fc, name, ft = struct.unpack_from("<IIIII", data, d)
            if not (oft or name or ft):
                break
            out.append(_cstr(data, at(name)))
            d += 20
    delay_rva, _ = struct.unpack_from("<II", data, dd + 13 * 8)
    if delay_rva:
        d = at(delay_rva)
        while True:
            fields = struct.unpack_from("<8I", data, d)
            if not any(fields):
                break
            out.append(_cstr(data, at(fields[1])))
            d += 32
    return out


def read_runtime_deps(path: str):
    """(format, [libraries the loader must supply], [GLIBC_ versions required; ELF only])."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] == b"\x7fELF":
        _read_elf(data)  # the same 64-bit little-endian precondition binary_format holds
        needed, glibc = _elf_deps(data)
        return "elf", needed, glibc
    if data[:2] == b"MZ":
        return "pe", _pe_deps(data), []
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] in (0xFEEDFACF, 0xCAFEBABE, 0xBEBAFECA):
        _read_macho(data)  # refuses fat binaries, as binary_format does
        return "macho", _macho_deps(data), []
    raise RowFailure("unrecognised object format (first 4 bytes: %r)" % data[:4])


# =================================================================================================
# HELPERS
# =================================================================================================


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_archive(archive: str, dest: str) -> list:
    """Unpack `archive` into `dest` and return its member names, refusing traversal entries.

    Every member must be a regular file (only a leading `./` directory entry is allowed): one that
    was dropped here instead would escape `archive_shape`'s exact-contents comparison."""
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            infos = [i for i in zf.infolist() if i.filename != "./"]
            for i in infos:
                kind = stat.S_IFMT(i.external_attr >> 16)
                if i.filename.endswith("/") or kind not in (0, stat.S_IFREG):
                    raise RowFailure("archive member %r is not a regular file (mode type 0o%o)"
                                     % (i.filename, kind))
            names = [i.filename for i in infos]
            _refuse_traversal(names)
            zf.extractall(dest, members=infos)
    else:
        with tarfile.open(archive, "r:*") as tf:
            members = [m for m in tf.getmembers() if not (m.isdir() and m.name in (".", "./"))]
            for m in members:
                if not m.isfile():
                    raise RowFailure("archive member %r is not a regular file (tar type %r)"
                                     % (m.name, m.type))
            names = [m.name for m in members]
            _refuse_traversal(names)
            tf.extractall(dest, members=members)
    return sorted(names)


def _refuse_traversal(names: list) -> None:
    for n in names:
        if n.startswith("/") or ".." in n.replace("\\", "/").split("/"):
            raise RowFailure("archive member escapes the extraction directory: %r" % n)


def run(cmd: list, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("timeout", 120)  # an artifact that hangs must fail its row, not the whole job
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def http_body(url: str, timeout: float = 5.0) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 - fixed localhost URL
        return r.read().decode("utf-8", "replace").strip()


def require_free_listener(listen: str) -> None:
    """A pre-existing listener cannot supply the candidate's boot evidence."""
    host, port = listen.rsplit(":", 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            probe.bind((host, int(port)))
        except OSError as exc:
            raise RowFailure("the candidate's listen address %s is unavailable: %s" % (listen, exc)) from exc


def child_serves(proc, log_path: str, listen: str) -> bool:
    """Require this child's completed bind before accepting a health response on its port."""
    port = listen.rsplit(":", 1)[1]
    for _ in range(45):
        if proc.poll() is not None:
            return False
        # Use a separate descriptor: seeking the child's inherited stdout would move its write
        # offset too. The root emits this listener-specific line only after the bind succeeds.
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            bound = any("busbar listening" in line and listen in line for line in fh)
        if bound:
            try:
                if http_body("http://127.0.0.1:%s/healthz" % port) == "ok" and proc.poll() is None:
                    return True
            except (urllib.error.URLError, OSError):
                pass
        time.sleep(2)
    return False


# =================================================================================================
# THE CONTRACT ROWS
#
# One function per row id in release/artifact-contract.json. Each raises RowFailure with an
# operator-facing explanation, or returns a one-line note on success. `_assert_contract_is_whole`
# proves the two sets are identical, so this docstring cannot drift from the data file.
# =================================================================================================


def row_archive_shape(ctx) -> str:
    size = os.path.getsize(ctx.archive)
    if size < MIN_ARCHIVE_BYTES:
        raise RowFailure(
            "the archive is %d bytes, under the %d-byte floor. GitHub lists an asset row the moment "
            "an upload starts, so a truncated upload is indistinguishable from a good one by name "
            "alone." % (size, MIN_ARCHIVE_BYTES)
        )
    want = sorted([ctx.spec["exe"], "LICENSE", "NOTICE", "THIRD-PARTY-LICENSES"])
    if ctx.members != want:
        raise RowFailure(
            "the archive contains %r; the contract says exactly %r (the executable plus the LICENSE, NOTICE and "
            "THIRD-PARTY-LICENSES Apache-2.0 requires). The documented install is "
            "`tar -xzf ... && ./%s`, and install.sh copies that one executable: any other shape is a "
            "broken install on this platform." % (ctx.members, want, ctx.spec["exe"])
        )
    if not os.path.exists(ctx.exe):
        raise RowFailure("member %r did not materialise at %s" % (ctx.spec["exe"], ctx.exe))
    return "%d bytes, members %r" % (size, ctx.members)


def row_binary_format(ctx) -> str:
    fmt, arch, linkage = read_binary_identity(ctx.exe)
    want = (ctx.spec["format"], ctx.spec["arch"], ctx.spec["linkage"])
    got = (fmt, arch, linkage)
    if got != want:
        raise RowFailure(
            "the shipped binary is (format=%s arch=%s linkage=%s) but %s declares "
            "(format=%s arch=%s linkage=%s). An asset whose bytes do not match its name is 100%% "
            "broken for everyone who downloads it, and executing it on the runner that built it "
            "cannot notice." % (got + (ctx.target,) + want)
        )
    return "format=%s arch=%s linkage=%s" % got


# Keep aligned with parse_release_keys and scripts/release-key-guard.sh. Validation is deliberately
# before the byte search: an empty or ambiguous list is never evidence of embedded release trust.
def _key_list_ok(spec) -> bool:
    if not isinstance(spec, str):
        return False
    retired = "b18395a332803151b9cd40a71489a86a96d8bea3ee6a37a45f59dec197bacba7"
    ids, keys = set(), set()
    for entry in spec.split(","):
        parts = entry.split(":")
        key_id, algorithm = None, "ed25519"
        if len(parts) == 1:
            key = parts[0]
        elif len(parts) == 2:
            key_id, key = parts
        elif len(parts) == 3:
            key_id, algorithm, key = parts
        else:
            return False
        if key_id is not None and not re.fullmatch(r"[a-z0-9-]+", key_id):
            return False
        pattern = {"ed25519": r"[0-9a-fA-F]{64}", "p256": r"04[0-9a-fA-F]{128}"}.get(algorithm)
        if pattern is None or not re.fullmatch(pattern, key):
            return False
        material = (algorithm, key.lower())
        if key_id is None:
            key_id = "ed25519:" + key.lower()[:16]
        if key_id in ids or material in keys or (algorithm == "ed25519" and key.lower() == retired):
            return False
        ids.add(key_id)
        keys.add(material)
    return True


# A further `[id:][algorithm:]hex` entry joined to the list by a comma, on either side. The structure
# is matched rather than a bare comma, because unrelated string literals adjoin the list in a binary
# with no terminator between them. Whitespace is allowed because parse_release_keys trims it.
_KEY_ENTRY_BEFORE = re.compile(
    rb"[0-9a-f]{64}\s*,\s*(?:[a-z0-9-]+\s*:\s*)?(?:(?:ed25519|p256)\s*:\s*)?[a-z0-9-]*\Z")
_KEY_ENTRY_AFTER = re.compile(
    rb"\s*,\s*(?:[a-z0-9-]+\s*:\s*)?(?:(?:ed25519|p256)\s*:\s*)?[0-9a-f]{64}")


def _embeds_exact_key_list(blob: bytes, spec: str) -> bool:
    """Whether `blob` holds the key list `spec`, and nowhere as part of a longer list."""
    blob, needle = blob.lower(), spec.lower().encode()
    at = blob.find(needle)
    found = at >= 0
    while at >= 0:
        end = at + len(needle)
        if _KEY_ENTRY_BEFORE.search(blob[max(0, at - 1024):at]) or _KEY_ENTRY_AFTER.match(blob, end):
            return False
        at = blob.find(needle, at + 1)
    return found


def row_release_pubkey(ctx) -> str:
    key = ctx.pubkey
    if not _key_list_ok(key):
        raise RowFailure(
            "no usable BUSBAR_RELEASE_PUBKEY was supplied to the verifier (got %r). The verifier "
            "refuses to search for nothing and call it a pass: an empty needle is found in every "
            "binary." % key
        )
    with open(ctx.exe, "rb") as fh:
        blob = fh.read()
    if not _embeds_exact_key_list(blob, key):
        raise RowFailure(
            "the complete release public key list is NOT present in the shipped binary, or is there "
            "only as part of a longer list, whose extra keys the binary would trust too. "
            "`option_env!(\"BUSBAR_RELEASE_PUBKEY\")` is read at COMPILE time and fails silently to "
            "`None`, so the build was green and the comment claimed the key was baked in while this "
            "artifact carried none. This is exactly the busbar-aarch64-unknown-linux-gnu defect that "
            "shipped in 1.5.1, 1.5.2 and 1.5.3: on this platform every correctly-signed first-party "
            "plugin is refused and the only workaround is plugins.trust.allow_unsigned, which "
            "disables the requirement instead of trusting first-party. FIX: the build step must "
            "carry BUSBAR_RELEASE_PUBKEY; the release tooling (busbar-release build) refuses to build without it."
        )
    return "key %s… present" % key[:12]


def row_first_party_plugin(ctx) -> str:
    probe = ctx.targets["plugin_probe"]
    if not ctx.plugin or not os.path.exists(ctx.plugin):
        raise RowFailure(
            "the signed first-party plugin tarball (%s %s, asset %s) was not provided to the "
            "verifier, so the functional half of the key check could not run. A row that cannot run "
            "is RED, never skipped: this is the row that would have caught the aarch64 defect."
            % (probe["repo"], probe["tag"], ctx.spec["plugin_asset"])
        )
    work = os.path.join(ctx.work, "plugin-probe")
    plugins = os.path.join(work, "plugins")
    os.makedirs(plugins, exist_ok=True)
    shutil.copy2(ctx.plugin, os.path.join(plugins, os.path.basename(ctx.plugin)))
    providers = os.path.join(work, "providers.yaml")
    config = os.path.join(work, "config.yaml")
    with open(providers, "w") as fh:
        fh.write('mock:\n  protocol: openai\n  base_url: "http://127.0.0.1:9"\n')
    with open(config, "w") as fh:
        fh.write(
            'listen: "127.0.0.1:0"\n'
            "store: { module: memory }\n"
            "providers_file: %s\n"
            "providers:\n  mock:\n    api_key: { env: MOCK_KEY }\n"
            "models:\n  m:\n    provider: mock\n"
            "plugins:\n  enabled: true\n  dir: %s\n" % (json.dumps(providers), json.dumps(plugins))
        )
    env = dict(os.environ, BUSBAR_CONFIG=config, BUSBAR_PROVIDERS=providers, MOCK_KEY="x")
    proc = run([ctx.exe, "--list-plugins"], env=env)
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise RowFailure("`busbar --list-plugins` exited %d:\n%s" % (proc.returncode, out))
    # --list-plugins falls back to the DEFAULT plugins block with a mere [warn] when the config is
    # unreadable, and then honestly reports an empty inventory. Without these two assertions the row
    # would read "no plugin tarballs found", find no failure text, and go green having verified
    # nothing at all -- a check that passes without executing.
    if "plugins.enabled: true" not in out:
        raise RowFailure(
            "the binary did not read the probe config (no `plugins.enabled: true` in the output); it "
            "fell back to the default plugins block, so this row inspected NOTHING:\n%s" % out
        )
    if "no plugin tarballs found" in out:
        raise RowFailure("the binary found no plugin tarball in the probe directory:\n%s" % out)
    rows = [ln for ln in out.splitlines() if os.path.basename(ctx.plugin) in ln and "FILE" not in ln]
    if len(rows) != 1:
        raise RowFailure("expected exactly 1 inventory row for the probe plugin, got %d:\n%s" % (len(rows), out))
    line = rows[0].rstrip()
    verdict = judge_probe_row(probe, line)
    if verdict is not None:
        raise RowFailure(verdict)
    if probe["expect_status"] == "refused":
        return "%s %s is refused as a 1.5.x plugin, naming the rebuild" % (probe["repo"], probe["tag"])
    return "%s %s verifies as %s/%s" % (
        probe["repo"], probe["tag"], probe["expect_signature"], probe["expect_status"])


def judge_probe_row(probe, line):
    """The plugin probe's verdict on ONE `--list-plugins` row: `None` when the row is the state the
    probe expects, else the failure text.

    `expect_status` is `ready` (the row must carry `expect_signature` and end in `ready`) or
    `refused` (the STATUS column must be an `INVALID:` row carrying every `expect_refusal` string —
    a 1.5.x JSON-contract plugin is refused at boot naming the rebuild, THE DESIGN §11.8). Any other
    value, or a `refused` probe naming no refusal, is refused itself: a probe that expects nothing in
    particular passes on anything.
    """
    want_status = probe.get("expect_status")
    if want_status == "ready":
        want_sig = probe["expect_signature"]
        if re.search(r"\b%s\b" % re.escape(want_sig), line) and line.endswith(want_status):
            return None
        return (
            "the shipped binary does NOT accept a genuinely signed first-party plugin. Expected "
            "SIGNATURE `%s` and STATUS `%s`; got:\n  %s\n"
            "This is the functional form of the 1.5.3 aarch64 defect -- against that artifact this "
            "row reports `SIGNATURE: unsigned` and `SKIPPED: manifest claims first-party publisher "
            "'busbar' but this build embeds no busbar release key`. The plugin is a real signed "
            "release of %s %s, so a failure here means this binary's embedded key is missing or is "
            "not the public half of the key the plugin repos sign with."
            % (want_sig, want_status, line, probe["repo"], probe["tag"])
        )
    if want_status == "refused":
        needles = probe.get("expect_refusal")
        if not isinstance(needles, list) or not needles or not all(
                isinstance(n, str) and n for n in needles):
            return ("plugin_probe expects `refused` but names no refusal (`expect_refusal` must be a "
                    "non-empty list of non-empty strings); a refusal nobody named passes on any row")
        status = line.split(" INVALID: ", 1)
        if len(status) != 2:
            return (
                "the shipped binary did NOT refuse %s %s, a 1.5.x JSON-contract plugin: 1.6.0 loads "
                "no legacy plugin (THE DESIGN §11.8). Expected an `INVALID:` row naming the "
                "rebuild; got:\n  %s" % (probe["repo"], probe["tag"], line))
        missing = [n for n in needles if n not in status[1]]
        if missing:
            return (
                "the shipped binary refused %s %s, but not with the named refusal: the STATUS "
                "column lacks %s; got:\n  %s"
                % (probe["repo"], probe["tag"], ", ".join(repr(m) for m in missing), line))
        return None
    return ("plugin_probe.expect_status is %r; it must be `ready` or `refused`" % (want_status,))


def row_version_anchored(ctx) -> str:
    proc = run([ctx.exe, "--version"])
    if proc.returncode != 0:
        raise RowFailure("`busbar --version` exited %d:\n%s%s" % (proc.returncode, proc.stdout, proc.stderr))
    got = (proc.stdout or "").strip()
    want = re.compile(r"busbar %s" % re.escape(ctx.version))
    if not want.fullmatch(got):
        raise RowFailure(
            "`busbar --version` printed %r; the release is %s. The match is ANCHORED on both ends on "
            "purpose: a prefix match lets `%s` be satisfied by `%s0`, and a substring match lets a "
            "stale binary from another leg pass while claiming to be this release."
            % (got, ctx.version, ctx.version, ctx.version)
        )
    return got


def row_quickstart_boots(ctx) -> str:
    work = os.path.join(ctx.work, "quickstart")
    os.makedirs(work, exist_ok=True)
    # The exact minimal config from docs/getting-started.md Step 2. `listen` is OMITTED so the
    # documented default (0.0.0.0:8080) is itself part of what this proves.
    with open(os.path.join(work, "config.yaml"), "w") as fh:
        fh.write(
            "store: { module: memory }\n"
            "providers:\n  anthropic:\n    api_key: { env: ANTHROPIC_KEY }\n"
            "models:\n  claude-sonnet:\n    provider: anthropic\n"
        )
    src = os.path.join(ctx.repo_root, "providers.yaml")
    if not os.path.exists(src):
        raise RowFailure(
            "providers.yaml is not present at %s. The documented quickstart needs it beside the "
            "binary (install.sh fetches it), so without it this row cannot run -- and a row that "
            "cannot run is RED." % src
        )
    shutil.copy2(src, os.path.join(work, "providers.yaml"))
    env = dict(
        os.environ,
        BUSBAR_CONFIG=os.path.join(work, "config.yaml"),
        BUSBAR_PROVIDERS=os.path.join(work, "providers.yaml"),
        # Syntactically valid and deliberately fake: this row asserts BOOT and /healthz, which are
        # provider-independent, and must never spend a real provider call.
        ANTHROPIC_KEY="sk-ant-verify-artifact-dummy",
        RUST_LOG="info",
    )
    require_free_listener("0.0.0.0:8080")
    log_path = os.path.join(work, "busbar.log")
    log = open(log_path, "w+")
    proc = subprocess.Popen([ctx.exe], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        if child_serves(proc, log_path, "0.0.0.0:8080"):
            return "the documented minimal config boots and /healthz answers `ok`"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.flush()
        log.seek(0)
        tail = log.read()[-4000:]
        log.close()
    raise RowFailure(
        "the quickstart printed in the README and docs/getting-started.md does NOT work for this "
        "artifact: it never booted and answered `ok` on http://127.0.0.1:8080/healthz with the "
        "documented minimal config.yaml. A new user's first five minutes fail on this platform.\n"
        "--- busbar log ---\n%s" % tail
    )


def row_attestation(ctx) -> str:
    required = ("provenance_directory", "provenance_inventory_sha256",
                "provenance_trust", "provenance_trust_sha256")
    if any(not getattr(ctx, name, "") for name in required):
        raise RowFailure(
            "GitLab-native release provenance is not activated without a complete downloaded "
            "inventory and independently pinned inventory/trust digests. Supply all four "
            "--provenance-* inputs; GitHub attestations are not this release's trust path."
        )
    # This verifier comes from the trusted checkout, never from downloaded assets.
    sys.path.insert(0, os.path.join(HERE, "release"))

    try:
        import release_verifier

        result = release_verifier.verify(
            ctx.provenance_directory, ctx.provenance_inventory_sha256,
            ctx.provenance_trust, ctx.provenance_trust_sha256,
        )
        expected = {"name": os.path.basename(ctx.archive), "sha256": sha256_file(ctx.archive),
                    "target": ctx.target}
        matches = [row for row in result["subjects"]
                   if all(row.get(key) == value for key, value in expected.items())]
        if result["release"] != ctx.version.removeprefix("v") or len(matches) != 1:
            raise ValueError("archive/target/version differs from verified inventory")
    except Exception as error:
        raise RowFailure("GitLab-native provenance verification refused (%s)." % type(error).__name__) from None
    return "GitLab-native signed inventory, exact artifact provenance and SBOM mapping verified; SLSA level not assessed"


def _evidence(ctx, name: str) -> str:
    path = os.path.join(ctx.evidence or "", name)
    if not ctx.evidence or not os.path.isfile(path):
        raise RowFailure(
            "build evidence %r was not produced or not passed to the verifier (looked in %r). "
            "the release tooling (busbar-release build) writes it for EVERY target on the single build path, so its "
            "absence means either the build did not run that path or the evidence did not travel "
            "with the artifact." % (name, ctx.evidence)
        )
    with open(path) as fh:
        return fh.read()


def row_build_evidence(ctx) -> str:
    recorded = _evidence(ctx, "artifact.sha256").split()[0].strip().lower()
    actual = sha256_file(ctx.archive)
    if recorded != actual:
        raise RowFailure(
            "the build recorded SHA-256 %s for the archive it produced, but the archive that was "
            "actually downloaded from the release is %s. Every evidence-based row certifies the "
            "recorded bytes, so an unbound digest would let a build's PGO proof vouch for an "
            "artifact that build never made." % (recorded, actual)
        )
    return "evidence is bound to the shipped bytes (sha256 %s…)" % actual[:16]


def row_pgo_applied(ctx) -> str:
    text = _evidence(ctx, "busbar.pgo-verified")
    fields = dict(
        ln.split("=", 1) for ln in text.splitlines() if "=" in ln and not ln.startswith("#")
    )
    if fields.get("pgo-verified") != "1":
        raise RowFailure("the PGO proof marker is not marked verified:\n%s" % text)
    # The marker names the RUST TRIPLE pgo-build.sh actually built. For every ordinary target
    # that IS the target id; a variant artifact (same triple, different ISA floor — the arm64
    # armv8.0 compat build) declares `triple` in release-targets.json, and the marker must name
    # that shared triple. Comparing against the target id there would reject every variant's
    # genuine marker while still accepting nothing false: the leg-mixup this row exists to catch
    # is a marker from a DIFFERENT triple's leg.
    expected_triple = ctx.spec.get("triple", ctx.target)
    if fields.get("target") != expected_triple:
        raise RowFailure(
            "the PGO proof marker names target %r but this artifact builds triple %r. A marker "
            "from another leg is not proof about this one." % (fields.get("target"), expected_triple)
        )
    # And BECAUSE two legs can now share a triple, the marker's baseline flag is what keeps them
    # from vouching for each other: pgo-build.sh records arm64_baseline=1 on the armv8.0 build
    # and 0 on the default (+lse) build, and it must match what this target declares.
    want_baseline = "1" if ctx.spec.get("baseline", False) else "0"
    if fields.get("arm64_baseline", "0") != want_baseline:
        raise RowFailure(
            "the PGO proof marker records arm64_baseline=%r but this target declares baseline=%r. "
            "The armv8.0 compat build and the default (+lse) build share a triple; this flag is "
            "what proves the marker belongs to THIS variant and not its sibling."
            % (fields.get("arm64_baseline", "0"), want_baseline)
        )
    for key in ("profile_bytes", "profraw_count"):
        try:
            value = int(fields.get(key, "0"))
        except ValueError:
            value = 0
        if value <= 0:
            raise RowFailure(
                "the PGO proof marker records %s=%r. A zero here means the trainer flushed nothing "
                "and -Cprofile-use was a no-op, so the shipped binary is not PGO-optimised while "
                "the release claims it is." % (key, fields.get(key))
            )
    return "PGO verified: %s bytes of merged profile from %s .profraw" % (
        fields["profile_bytes"], fields["profraw_count"]
    )



def _version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def row_runtime_deps(ctx) -> str:
    """W17: the binary needs nothing at run time beyond the OS's own C runtime and loader."""
    row = ctx.contract_rows["runtime_deps"]
    fmt, deps, glibc = read_runtime_deps(ctx.exe)
    if fmt == "elf":
        allowed = set(row["elf_allowed"])
        extra = sorted(d for d in deps if d not in allowed)
        if extra:
            raise RowFailure(
                "the binary needs %s at run time, beyond the OS C runtime (%s). Every dependency "
                "other than libc and its loader is linked in, so a user installs nothing; a new "
                "DT_NEEDED is a library some hosts lack, and the binary will not start there."
                % (extra, ", ".join(sorted(allowed)))
            )
        if "libc.so.6" not in deps:
            raise RowFailure(
                "the binary does not link glibc (DT_NEEDED: %s). Every linux-gnu target is a glibc "
                "dynamic binary so it can dlopen a dropped-in plugin; a static binary cannot." % deps
            )
        floor = ctx.spec.get("glibc_max")
        if not floor:
            raise RowFailure(
                "target %s is an ELF target with no `glibc_max` in release-targets.json, so its glibc "
                "floor is unbounded: whatever the build host had, users need. Declare the baseline."
                % ctx.target
            )
        newest = glibc[-1] if glibc else "GLIBC_0"
        if _version_tuple(newest[6:]) > _version_tuple(floor):
            over = [v for v in glibc if _version_tuple(v[6:]) > _version_tuple(floor)]
            raise RowFailure(
                "the binary requires %s, above the declared glibc_max %s: it will not start on the "
                "baseline distros that floor promises. It was linked against a newer glibc than the "
                "pinned build image (release-targets.json `linux_build_image`). Build it through "
                "scripts/release/in-baseline.sh." % (", ".join(over), floor)
            )
        return "needs %s; newest symbol %s <= glibc_max %s" % (", ".join(deps), newest, floor)
    if fmt == "macho":
        allowed = set(row["macho_allowed"])
        extra = sorted(d for d in deps if d not in allowed)
        if extra or not deps:
            raise RowFailure(
                "the binary loads %s; the contract allows only %s (libSystem, the one library Apple "
                "supports linking dynamically). Anything else is a dylib or framework a user's Mac "
                "may not carry, or a Homebrew path that exists only on the build host."
                % (deps or "<nothing>", sorted(allowed))
            )
        return "loads only %s" % ", ".join(deps)
    denied = tuple(row["pe_denied_prefixes"])
    crt = sorted(d for d in deps if d.lower().startswith(denied))
    if crt:
        raise RowFailure(
            "the binary imports the C runtime from %s, so it needs the Visual C++ Redistributable "
            "(or a UCRT install) on the user's machine. The MSVC target builds with "
            "-Ctarget-feature=+crt-static (the release tooling (busbar-release build), .cargo/config.toml); its absence "
            "here means the flag did not reach the link." % crt
        )
    return "imports %d system DLL(s), no C runtime DLL" % len(deps)


def _dropin_manifest(tarball: str) -> dict:
    """The manifest.json inside a plugin tarball (the alias names the plugin in config)."""
    with tarfile.open(tarball, "r:*") as tf:
        for m in tf.getmembers():
            if m.isfile() and m.name.rsplit("/", 1)[-1] == "manifest.json":
                return json.loads(tf.extractfile(m).read())
    raise RowFailure("%s carries no manifest.json; it is not a plugin tarball" % tarball)


def _dropin_config(plugins_dir: str, alias: str, listen: str) -> str:
    # The quickstart's minimal config plus the four things a dropped-in store needs (docs/plugins.md):
    # plugins on, an ABSOLUTE dir, a trust posture that admits the unsigned probe (trust has its own
    # rows; this one is about the loader), and `store.module` naming it, so boot has to load it.
    return (
        "listen: %s\n"
        "providers:\n  anthropic:\n    api_key: { env: ANTHROPIC_KEY }\n"
        "models:\n  claude-sonnet:\n    provider: anthropic\n"
        "plugins:\n  enabled: true\n  dir: %s\n"
        "  trust:\n    allow_unsigned: true\n    allow_third_party: true\n"
        "store:\n  module: %s\n" % (json.dumps(listen), json.dumps(plugins_dir), json.dumps(alias))
    )


def row_dropin_loads(ctx) -> str:
    """W17: the shipped binary dlopens a dropped-in plugin and boots on it."""
    if not ctx.dropin_plugin:
        raise RowFailure(
            "no drop-in probe plugin was passed to the verifier (--dropin-plugin; build it with "
            "scripts/release/dropin-probe.sh for this target). A row that cannot run is RED: this is "
            "the only row that proves the binary can load a dropped-in plugin at all."
        )
    alias = _dropin_manifest(ctx.dropin_plugin).get("alias") or ""
    if not alias:
        raise RowFailure("the probe plugin's manifest names no alias to configure it by")
    work = os.path.join(ctx.work, "dropin")
    pdir = os.path.join(work, "plugins")
    os.makedirs(pdir, exist_ok=True)
    shutil.copy2(ctx.dropin_plugin, os.path.join(pdir, os.path.basename(ctx.dropin_plugin)))
    with open(os.path.join(work, "config.yaml"), "w") as fh:
        fh.write(_dropin_config(os.path.abspath(pdir), alias, "127.0.0.1:18089"))
    shutil.copy2(os.path.join(ctx.repo_root, "providers.yaml"), os.path.join(work, "providers.yaml"))
    env = dict(
        os.environ,
        BUSBAR_CONFIG=os.path.join(work, "config.yaml"),
        BUSBAR_PROVIDERS=os.path.join(work, "providers.yaml"),
        ANTHROPIC_KEY="sk-ant-verify-artifact-dummy",
        RUST_LOG="info",
    )
    require_free_listener("127.0.0.1:18089")
    log_path = os.path.join(work, "busbar.log")
    log = open(log_path, "w+")
    proc = subprocess.Popen([ctx.exe], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        if child_serves(proc, log_path, "127.0.0.1:18089"):
            return "booted with store.module: %s loaded from the dropped-in %s" % (
                alias, os.path.basename(ctx.dropin_plugin))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.flush()
        log.seek(0)
        tail = log.read()[-4000:]
        log.close()
    raise RowFailure(
        "the binary did not boot on a dropped-in plugin: with `store.module: %s` naming the probe in "
        "plugins.dir it never answered `ok` on /healthz. A configured store that cannot load refuses "
        "the boot, so this binary cannot load dropped-in plugins on this platform (a static musl "
        "build reports `Dynamic loading not supported` / `dlopen failed`).\n--- busbar log ---\n%s"
        % (alias, tail)
    )


# =================================================================================================
# THE IMAGE ROWS
#
# The image is a DIFFERENT ARTIFACT CLASS from the release tarballs, and it is the one that has
# actually broken in production. busbar 1.5.3's image did not boot under ANY documented invocation
# `USER 65532:65532` against a root-owned `/etc/busbar` in a `FROM scratch` image, so
# the overlay backend was unwritable and boot refused. Every gate was green, because nothing ran the
# image. These rows run it.
#
# ADDRESSED BY DIGEST, NEVER BY TAG. A tag is a moving pointer; verifying `:1.5.4` proves something
# about whatever that name meant at the moment of the pull, which is exactly the property an
# immutable-tag policy exists to stop us relying on. The digest is the artifact.
# =================================================================================================


def _image_ref(ctx) -> str:
    """The digest-pinned reference for the platform under test, or a hard failure."""
    if not getattr(ctx, "image", ""):
        raise AssertionError(
            "no image reference was passed to the verifier (--image), so the image rows could not "
            "run. A row that cannot run is RED, never skipped: these are the rows that would have "
            "caught the release whose image did not boot at all."
        )
    if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", ctx.image):
        raise RowFailure("the image reference must name a complete sha256 digest, never a tag: %r" % ctx.image)
    return ctx.image


def _remove_candidate(name: str) -> None:
    removed = run(["docker", "rm", "-f", name], timeout=20)
    if removed.returncode != 0 and "No such container" not in (removed.stderr or ""):
        raise RowFailure("could not remove candidate container %s: %s" % (name, removed.stderr))


def _docker(ctx, args: list, timeout: int = 120):
    name = "busbar-verify-%s" % uuid.uuid4().hex
    cmd = ["docker", "run", "--name", name, "--platform", ctx.spec["platform"]] + args
    try:
        return run(cmd, timeout=timeout)
    finally:
        # A timed-out CLI may already have created a still-running container.
        _remove_candidate(name)


def _image_boot_log(ctx, args: list) -> str:
    """Poll this invocation's detached server, then remove that container on every exit path."""
    name = "busbar-verify-%s" % uuid.uuid4().hex
    blob = ""
    created = False
    try:
        started = run(["docker", "run", "-d", "--name", name,
                       "--platform", ctx.spec["platform"]] + args, timeout=90)
        if started.returncode != 0:
            raise RowFailure("could not start the image: %s" % (started.stderr or "").strip()[:300])
        created = True
        for _ in range(45):
            logs = run(["docker", "logs", name], timeout=20)
            if logs.returncode != 0:
                raise RowFailure("could not read the candidate container's log: %s" % logs.stderr)
            blob = (logs.stdout or "") + (logs.stderr or "")
            state = run(["docker", "inspect", "--format", "{{.State.Running}}", name], timeout=20)
            if state.returncode != 0:
                raise RowFailure("could not inspect the candidate container: %s" % state.stderr)
            running = (state.stdout or "").strip()
            if running == "false":
                break
            if running != "true":
                raise RowFailure("the candidate container returned an unknown running state: %r" % running)
            if "busbar listening" in blob.lower():
                return blob
            time.sleep(2)
    finally:
        # The random name belongs only to this invocation, including when docker run times out
        # after the daemon created the container but before its client returned an id.
        removed = run(["docker", "rm", "-f", name], timeout=20)
        if created and removed.returncode != 0:
            raise RowFailure("could not remove the candidate container %s: %s" % (name, removed.stderr))
    raise RowFailure("the image did not remain running and report listening:\n%s" % blob.strip()[-1500:])


_PROBE_ADMIN_TOKEN_ENV = (
    "BUSBAR_ADMIN_TOKEN_SHA256=" + hashlib.sha256(b"verify-artifact-probe").hexdigest()
)


def row_image_boots_documented_quickstart(ctx) -> str:
    """Run the image the way the docs tell a user to run it, and require it to serve."""
    ref = _image_ref(ctx)
    # Run it as a SERVER, which is what the quickstart tells a user to do. An earlier draft of this
    # row ran `--version` and PASSED against the 1.5.3 image -- the very artifact that is known to
    # cannot boot. `--version` prints and exits before the config is loaded, so it proves the binary
    # executes and nothing more. The defect lives in the boot path, so the row has to reach it.
    _image_boot_log(
        ctx,
        [
            "-e",
            _PROBE_ADMIN_TOKEN_ENV,
            "-e",
            "ANTHROPIC_KEY=verify-artifact-probe",
            ref,
        ],
    )
    # REACHING `listening` is the property, and it is the ONLY thing this row asserts.
    #
    # An earlier draft also failed on any `[error]` line, which was wrong in both directions. busbar
    # logs a legitimate `[error] auth is DISABLED ... OPEN RELAY` warning on a config that still
    # boots and serves, so that draft failed a working image. And a refusal exits the container
    # while `docker run` can still surface 0, so the exit code alone cannot carry the verdict
    # either. "Did it get to serving?" is the question a user's quickstart actually asks.
    return "boots and listens under the documented invocation"


def row_image_runs_as_nonroot(ctx) -> str:
    """The image must not run as root.

    Stated as its own row because the OBVIOUS repair for a boot failure is to run as root, which
    would turn this contract green while trading a boot bug for a privilege regression. Read from
    the image config rather than from the Dockerfile: the Dockerfile is the intent, the config is
    what ships.
    """
    ref = _image_ref(ctx)
    out = run(["docker", "image", "inspect", "--format", "{{.Config.User}}", ref])
    user = (out.stdout or "").strip()
    if out.returncode != 0:
        raise AssertionError("could not inspect the image config: %s" % (out.stderr or "").strip()[:300])
    uid = user.partition(":")[0]
    if not uid or uid == "root" or re.fullmatch(r"[+-]?0+", uid):
        raise AssertionError(
            "the image runs as %r. It ships a non-root UID deliberately, and restoring boot by "
            "running as root would look identical in CI while removing that property."
            % (user or "<unset, which means root>")
        )
    return "runs as %s" % user


def _binary_out_of_image(ctx, ref: str, dest_name: str) -> str:
    """Copy the shipped executable out of the image and return its local path.

    Shared by the two image rows that must read the BYTES rather than ask the running program: a
    program that is asked the wrong question answers agreeably.
    """
    name = "busbar-verify-%s" % uuid.uuid4().hex
    try:
        out = run(["docker", "create", "--name", name, "--platform", ctx.spec["platform"], ref], timeout=90)
        if out.returncode != 0:
            raise AssertionError("could not create a container to read the image: %s"
                                 % (out.stderr or "").strip()[:300])
        # The bytes read must be the bytes the image runs, so the entrypoint must name that file.
        shown = run(["docker", "inspect", "--format", "{{json .Config.Entrypoint}}", name], timeout=20)
        want = ["/" + ctx.spec["exe"]]
        if shown.returncode != 0 or json.loads(shown.stdout or "null") != want:
            raise AssertionError("the image's entrypoint is %s; the contract says exactly %s"
                                 % ((shown.stdout or shown.stderr or "").strip()[:300], json.dumps(want)))
        dest = os.path.join(ctx.work, dest_name)
        os.makedirs(dest, exist_ok=True)
        cp = run(["docker", "cp", "%s:%s" % (name, want[0]), dest], timeout=30)
        if cp.returncode != 0:
            raise AssertionError(
                "could not read %s out of the image: %s" % (ctx.spec["exe"], (cp.stderr or "").strip()[:300])
            )
        return os.path.join(dest, ctx.spec["exe"])
    finally:
        _remove_candidate(name)


def row_image_release_pubkey(ctx) -> str:
    """The image's key is read from the bytes inside it, never inferred from the tarball.

    THIS ROW USED TO ASSERT NOTHING, AND ITS TARBALL TWIN IS WHY THAT IS KNOWN.

    It ran `--list-plugins` against the image and failed only if the output CONTAINED the string
    "embeds no busbar release key". The image ships with an EMPTY plugin directory, so busbar has
    no plugin to refuse and never emits that string — it cannot, there is nothing to verify a
    signature for. The row therefore passed on a keyless image exactly as it passed on a good one,
    which is the #52 defect walking straight through the check written to catch it in the other
    artifact class. The tarball twin (`row_release_pubkey`) does not have this hole: it opens the
    binary and searches for the complete root list's bytes, a POSITIVE assertion a missing key cannot
    satisfy. Its own comment even says why — "an empty needle is found in every binary" — and the
    same reasoning applies to an absent error message: the absence of a complaint is not evidence,
    when nothing asked for one.

    So this row now makes the same positive assertion the twin does, on the bytes that actually
    ship inside the image, and keeps the runtime probe as a second, subordinate signal.
    """
    ref = _image_ref(ctx)
    if not _key_list_ok(ctx.pubkey):
        raise AssertionError(
            "no usable BUSBAR_RELEASE_PUBKEY was supplied to the verifier (got %r), so this row "
            "could not run. Unknown is not green, and an empty needle is found in every binary."
            % ctx.pubkey
        )
    exe = _binary_out_of_image(ctx, ref, "pubkey-probe")
    with open(exe, "rb") as fh:
        blob_bytes = fh.read()
    if not _embeds_exact_key_list(blob_bytes, ctx.pubkey):
        raise AssertionError(
            "the binary INSIDE the image does not contain the complete release public key list, so it "
            "refuses every correctly-signed first-party plugin, or it holds that list only as part of "
            "a longer one, whose extra keys it would trust too. "
            "`option_env!(\"BUSBAR_RELEASE_PUBKEY\")` is read at COMPILE time and fails silently to "
            "None: the image build must carry the variable. This is the aarch64 defect (#52), in "
            "the other artifact class. FIX: the image must package the linux-gnu release binary "
            "(its packaged_into row), which the release tooling (busbar-release build) refuses to build keyless."
        )
    # Subordinate, and deliberately not the verdict: it is a runtime cross-check, and with an empty
    # plugin directory it has nothing to say either way.
    out = _docker(ctx, ["-e", _PROBE_ADMIN_TOKEN_ENV, ref, "--list-plugins"])
    runtime = (out.stdout or "") + (out.stderr or "")
    if "embeds no busbar release key" in runtime:
        raise AssertionError(
            "the key bytes are present in the image's binary but the running program still reports "
            "that it embeds no release key — the key is in the file and not wired to the verifier, "
            "which is a worse fault than a missing key because every static check would pass. "
            "Output: %s" % runtime.strip()[:300]
        )
    return "the image's binary embeds the release key %s… in its bytes" % ctx.pubkey[:12]


def row_image_version_anchored(ctx) -> str:
    """Read the version from the RUNNING image, anchored, so 1.5.4 is not satisfied by 1.5.40."""
    ref = _image_ref(ctx)
    out = _docker(ctx, ["-e", _PROBE_ADMIN_TOKEN_ENV, ref, "--version"])
    text = (out.stdout or "").strip()
    reported = re.search(r"(?m)^busbar ([^\s]+)(?:[ \t].*)?$", text)
    if out.returncode != 0 or not reported or reported.group(1) != ctx.version:
        raise AssertionError(
            "the image --version exited %s and reported %r; expected a successful `busbar %s` line"
            % (out.returncode, text[:200], ctx.version)
        )
    return "reports %s" % ctx.version



def row_image_matches_packaged_binary(ctx) -> str:
    """The binary INSIDE the image must be the artifact the single build path produced.

    This is the row that makes the image a PACKAGE rather than a second build. Without it the
    image could be assembled from a separately-compiled binary and every other row would still
    pass — which is exactly how one release artifact came to embed the plugin release key while its
    sibling did not: two build paths, one release, and nothing comparing their outputs.

    Compared by SHA-256 of the bytes, because that is the only comparison that cannot be satisfied
    by two binaries that merely behave alike today.
    """
    ref = _image_ref(ctx)
    expected = getattr(ctx, "packaged_from", "")
    if not expected:
        raise AssertionError(
            "the linux-gnu artifact this image is packaged from was not passed to the verifier "
            "(--packaged-from), so it could not be proven that the image contains it rather than a "
            "separately-built binary. A row that cannot run is RED, never skipped."
        )
    want = sha256_file(expected)
    got = sha256_file(_binary_out_of_image(ctx, ref, "from-image"))
    if got != want:
        raise AssertionError(
            "the binary in the image is NOT the artifact the build produced for this platform.\n"
            "  image:  %s\n  built:  %s\n"
            "  The image is supposed to PACKAGE the release binary, not compile its own. Two build "
            "paths producing one release is how a property proven on one artifact silently fails to "
            "hold on another." % (got, want)
        )
    return "packages the built artifact exactly (%s)" % got[:12]


def row_image_dropin_loads(ctx) -> str:
    """`dropin_loads`, inside the image: the container can load a dropped-in plugin."""
    ref = _image_ref(ctx)
    if not ctx.dropin_plugin:
        raise AssertionError(
            "no drop-in probe plugin was passed to the verifier (--dropin-plugin). A row that cannot "
            "run is RED: until W17 the image was a static musl binary FROM scratch, which can load "
            "no dropped-in plugin, and nothing noticed because nothing ever tried."
        )
    alias = _dropin_manifest(ctx.dropin_plugin).get("alias") or ""
    if not alias:
        raise RowFailure("the probe plugin's manifest names no alias to configure it by")
    work = os.path.join(ctx.work, "image-dropin")
    os.makedirs(os.path.join(work, "plugins"), exist_ok=True)
    shutil.copy2(ctx.dropin_plugin, os.path.join(work, "plugins", os.path.basename(ctx.dropin_plugin)))
    with open(os.path.join(work, "config.yaml"), "w") as fh:
        fh.write(_dropin_config("/etc/busbar/plugins", alias, "0.0.0.0:8080"))
    # World-readable: the image runs as uid 65532, not as the verifier's user.
    for root, dirs, files in os.walk(work):
        for d in dirs:
            os.chmod(os.path.join(root, d), 0o755)
        for f in files:
            os.chmod(os.path.join(root, f), 0o644)
    _image_boot_log(ctx, [
        "-e",
        _PROBE_ADMIN_TOKEN_ENV,
        "-e",
        "ANTHROPIC_KEY=verify-artifact-probe",
        "-v", "%s:/etc/busbar/config.yaml:ro" % os.path.join(work, "config.yaml"),
        "-v", "%s:/etc/busbar/plugins:ro" % os.path.join(work, "plugins"), ref,
    ])
    return "the image booted with store.module: %s loaded from a dropped-in plugin" % alias


CHECKS = {
    "archive_shape": row_archive_shape,
    "binary_format": row_binary_format,
    "release_pubkey": row_release_pubkey,
    "first_party_plugin": row_first_party_plugin,
    "version_anchored": row_version_anchored,
    "quickstart_boots": row_quickstart_boots,
    "attestation": row_attestation,
    "build_evidence": row_build_evidence,
    "pgo_applied": row_pgo_applied,
    "runtime_deps": row_runtime_deps,
    "dropin_loads": row_dropin_loads,
    "image_boots_documented_quickstart": row_image_boots_documented_quickstart,
    "image_runs_as_nonroot": row_image_runs_as_nonroot,
    "image_release_pubkey": row_image_release_pubkey,
    "image_version_anchored": row_image_version_anchored,
    "image_matches_packaged_binary": row_image_matches_packaged_binary,
    "image_dropin_loads": row_image_dropin_loads,
}


# =================================================================================================
# CONTRACT WHOLENESS, ROW SELECTION, AND THE RUN
# =================================================================================================


def _assert_contract_is_whole(contract: dict) -> list:
    """SET EQUALITY between the declared rows and the implemented checks, plus a count floor.

    A loop over a discovered set with no floor passes when the set is empty, so a truncated or
    empty contract file would otherwise verify every artifact against nothing and report green."""
    rows = contract.get("rows") or []
    declared = [r["id"] for r in rows]
    if len(declared) != len(set(declared)):
        raise SystemExit("contract: duplicate row ids in %r" % declared)
    floor = int(contract.get("min_rows", 0))
    if floor <= 0:
        raise SystemExit("contract: min_rows must be a positive floor; got %r" % contract.get("min_rows"))
    if len(rows) < floor:
        raise SystemExit(
            "contract: %d rows declared, floor is %d. Verifying an artifact against fewer rows than "
            "the contract promises is a check that passes without executing." % (len(rows), floor)
        )
    missing = sorted(set(declared) - set(CHECKS))
    orphan = sorted(set(CHECKS) - set(declared))
    if missing:
        raise SystemExit(
            "contract: rows %s are declared in artifact-contract.json with no implementation in "
            "verify-artifact.py. A declared-but-unimplemented row is a property everybody believes "
            "is checked and nobody checks." % missing
        )
    if orphan:
        raise SystemExit(
            "contract: checks %s are implemented in verify-artifact.py but declared nowhere in "
            "artifact-contract.json. The contract is supposed to be the readable statement of what "
            "ships; a check outside it is invisible to everyone reading the contract." % orphan
        )
    return rows


def row_coverage(rows: list, targets: dict) -> dict:
    """Which declared rows does anything actually EXECUTE, and against which targets?

    THE THIRD WAY A CONTRACT CAN LIE, AFTER "declared but unimplemented" AND "implemented but
    undeclared". `_assert_contract_is_whole` catches both of those by set equality, and neither is
    the state this repository is in. The state it is IN is: fourteen rows declared, fourteen
    implemented, set equality satisfied, and FIVE of them run against nothing, ever.

    The five `kind: image` rows apply only to targets whose `kind` is `image`. Both such targets in
    release/release-targets.json carry `published: false`, and release-stage.yml's `targets` job
    built the verify matrix from the PUBLISHED targets only (deliberately — `cargo build --target
    image-linux-amd64` is not a thing). So `image_boots_documented_quickstart`,
    `image_runs_as_nonroot`, `image_release_pubkey`, `image_version_anchored` and
    `image_matches_packaged_binary` were written, correct, reviewed, covered by set equality — and
    had never executed. Every reader of the contract saw fourteen properties asserted about what
    ships. Nine were.

    That is worse than an absent check, because an absent check is visibly absent. This function
    makes it visible: it returns, per row, the targets that make it applicable, split by whether
    the release pipeline verifies that target at all. `main()` names every uncovered row in its
    output and in the job summary, and `--coverage` exits non-zero on one, so the gap is a gate.

    "VERIFIED" IS `published == true` OR `kind == image`, AND THE SECOND HALF IS NOT A CONCESSION.
    It is the same rule as before — the set of targets release-stage.yml actually runs a contract
    leg over — restated after that file grew a second such leg. `targets` now emits TWO matrices
    from this same file: `matrix` (the published set, verified by the `verify-artifact` job against
    the released archive) and `images` (the `kind: image` set, verified by the `verify-image` job
    against the digest `stage-image` pushed, with the linux-gnu artifact the image packages passed in as
    `--packaged-from`). Deriving this report from the same predicates the workflow derives its
    matrices from is what keeps it from drifting into claiming coverage the pipeline does not
    provide — in EITHER direction: claiming a gap that has been closed trains readers to ignore the
    gap report, which costs exactly as much as missing a real one.

    Since W17 there is no unpublished binary: the image packages the PUBLISHED linux-gnu binary
    (the musl rows that used to feed it are gone, because a static musl binary cannot dlopen), so
    the full binary contract runs against the very bytes inside the image, and
    `image_matches_packaged_binary` proves they are the same bytes. `unverified_targets` stays as
    the guard for any future `published: false` row.
    """
    specs = targets.get("targets") or []
    verified_specs = [t for t in specs
                      if t.get("published") is True or t.get("kind") == "image"]
    out = {
        "verified_targets": [t["target"] for t in verified_specs],
        # The TARGET-level half of the same gap: a `published: false` binary is built and opened by
        # no leg of the verify matrix. Its rows may be covered on the published targets, which is
        # exactly the confusion worth naming: a row being covered SOMEWHERE is not that row being
        # covered on THESE bytes. (Until W17 these were the musl binaries inside the image.)
        # The complement of the verified set, computed FROM it rather than restated as its own
        # predicate: two predicates for one partition drift, and this one did — the image targets
        # went on being listed here as "opened by no contract run" the moment a job started running
        # five contract rows against them.
        "unverified_targets": [t["target"] for t in specs if t not in verified_specs],
        "rows": {},
        "gaps": [],
    }
    for row in rows:
        covered = [t["target"] for t in verified_specs if applies(row, t)]
        declared_for = [t["target"] for t in specs if applies(row, t)]
        out["rows"][row["id"]] = {"covered_by": covered, "applies_to": declared_for}
        if not covered:
            out["gaps"].append(row["id"])
    return out


def print_coverage_gaps(cov: dict, contract_path: str) -> None:
    """Name every unexecuted row, in the run's own output. Never a silent pass."""
    if cov["unverified_targets"]:
        print("\nUNVERIFIED TARGETS — declared in the targets file, opened by no contract run: %s"
              % ", ".join(cov["unverified_targets"]))
        print("  No leg runs the BINARY rows (archive_shape, release_pubkey, runtime_deps, dropin_loads,")
        print("  …) against these bytes, so every such property proven below is proven about other")
        print("  artifacts. Publish them, or package the published binary instead (W17 did that for")
        print("  the image), so the contract runs over the bytes that ship.")
    if not cov["gaps"]:
        print("coverage: every declared contract row is executed by at least one verified target.")
        return
    print("\n" + "=" * 96)
    print("COVERAGE GAP — %d declared contract row(s) are executed by NOTHING:" % len(cov["gaps"]))
    for rid in cov["gaps"]:
        info = cov["rows"][rid]
        where = ", ".join(info["applies_to"]) or "<no declared target at all>"
        print("  GAP  %-36s applies to: %s" % (rid, where))
        print("       ...none of which is verified (verified = published:true in the targets file)")
    print(
        "\nThese rows are declared in %s and implemented in this file, so set equality is satisfied\n"
        "and nothing else in the pipeline can tell they never ran. A row that never executes is not\n"
        "a property that holds; it is a property nobody has looked at. Fix, in one of two ways:\n"
        "  (a) give the pipeline a leg that runs them — for the image rows that means invoking this\n"
        "      verifier with --target image-linux-amd64/arm64 --image <digest> --packaged-from <gnu\n"
        "      artifact> from the job that stages the image, where the image and its gnu input both\n"
        "      exist; or\n"
        "  (b) delete the rows, so the contract stops advertising coverage that does not exist.\n"
        "Doing neither is the only outcome this report refuses to let pass quietly." % contract_path
    )
    print("=" * 96)


def applies(row: dict, spec: dict) -> bool:
    """A row applies unless its `applies_when` disagrees with the target's OWN declaration."""
    for key, want in (row.get("applies_when") or {}).items():
        if key not in spec:
            raise SystemExit(
                "contract row %r gates on %r, which no target declares in release-targets.json. A "
                "gate on an absent field silently switches the row off for every target."
                % (row["id"], key)
            )
        # A field whose TYPE drifted -- a bool that became the string "true" -- compares unequal and
        # switches the row OFF in the GREEN direction. That is the exact drift the applicable-row
        # floor in main() names ("a bool that became a string"), and the floor is far too coarse to
        # catch it: flipping `published` and `pgo` to strings on one target drops first_party_plugin,
        # attestation and pgo_applied -- the rows that catch the aarch64 key defect and the PGO proof
        # -- and 6 remaining rows still clear a floor of 2. A type disagreement is a broken
        # declaration, never a deliberate exemption, so it is fatal rather than a quiet non-match.
        # `type(...) is not type(...)` rather than isinstance, because bool is a subclass of int.
        if type(spec[key]) is not type(want):
            raise SystemExit(
                "contract row %r gates on %s == %r (%s), but target %r declares %r (%s). A field "
                "whose type drifted compares unequal and switches the row off silently, in the "
                "green direction -- the artifact would then be verified against fewer rows than the "
                "contract promises and still report PASS."
                % (row["id"], key, want, type(want).__name__,
                   spec.get("target"), spec[key], type(spec[key]).__name__)
            )
        if spec[key] != want:
            return False
    return True


class Ctx:
    pass


def selftest(contract_path: str = DEFAULT_CONTRACT, targets_path: str = DEFAULT_TARGETS) -> int:
    """Prove the CONTRACT-WHOLENESS guards discriminate, by constructing each failure state.

    It ALSO runs the coverage gate (`coverage_main`) over `contract_path` x `targets_path` — the real
    files by default — and fails on a gap. `--coverage` was the only refusal in this file and no
    workflow ever passed it, so a declared row that nothing executes could never go red. `--selftest`
    is the invocation CI already makes, so the gate rides on it rather than waiting on a second step.

    Without this the guards are only ever exercised by a well-formed contract, so they would look
    identical to guards that parse nothing and return the rows unchanged. Every case below asserts
    that a SPECIFIC malformation is refused; a case that stops failing means the guard it covers has
    silently stopped guarding.

    Embedded-root rows also run against local byte fixtures below. Other artifact behavior needs
    a real artifact, and the honest proof for that is running the verifier against one. This ran on
    released bytes: busbar 1.5.3's aarch64-unknown-linux-gnu artifact FAILS `release_pubkey` and its
    x86_64-unknown-linux-gnu artifact PASSES it, which is this file catching the exact defect that
    motivated it, on production artifacts rather than fixtures.
    """
    # EVERY implemented check, because set equality runs both ways: a "well-formed" fixture that
    # declared only some of them would be refused as orphaning the rest — which is the guard working,
    # and would have made the control case fail for the wrong reason.
    all_ids = list(CHECKS)
    good = {"min_rows": len(all_ids), "rows": [{"id": rid} for rid in all_ids]}
    cases = []

    def case(name, contract, want_fail, why):
        cases.append((name, contract, want_fail, why))

    case("a whole contract", good, False, "the well-formed case must pass, or every case below is vacuous")
    case(
        "min_rows absent",
        {"rows": good["rows"]},
        True,
        "a contract with no floor verifies against however many rows survive a bad edit",
    )
    case(
        "min_rows zero",
        {"min_rows": 0, "rows": good["rows"]},
        True,
        "a floor of zero is not a floor; an empty contract would then verify everything against nothing",
    )
    case(
        "fewer rows than the floor",
        {"min_rows": len(all_ids) + 3, "rows": good["rows"]},
        True,
        "a truncated contract must be refused rather than quietly checking less",
    )
    case(
        "a declared row with no implementation",
        {"min_rows": 1, "rows": [{"id": "no_such_row_is_implemented"}]},
        True,
        "a declared-but-unimplemented row is a property everybody believes is checked and nobody checks",
    )
    case(
        "an implemented check declared nowhere",
        {"min_rows": 1, "rows": [{"id": all_ids[0]}]},
        True,
        "set equality runs BOTH ways: a check outside the contract is invisible to anyone reading it",
    )
    case(
        "duplicate row ids",
        {"min_rows": 2, "rows": [{"id": all_ids[0]}, {"id": all_ids[0]}]},
        True,
        "a duplicated id can satisfy a count floor while covering fewer properties than it claims",
    )

    failures = 0
    for name, contract, want_fail, why in cases:
        try:
            _assert_contract_is_whole(contract)
            got_fail = False
        except SystemExit:
            got_fail = True
        ok = got_fail == want_fail
        if not ok:
            failures += 1
        print(
            "  [%s] %-38s -> %s (expected %s)\n         %s"
            % ("ok" if ok else "FAILED", name,
               "refused" if got_fail else "accepted",
               "refused" if want_fail else "accepted", why)
        )

    # `applies_when` gating on a field no target declares would switch a row off for EVERY target
    # while looking like a deliberate exemption. Proven rather than asserted.
    try:
        applies({"id": "x", "applies_when": {"a_field_no_target_declares": True}}, {"target": "t"})
        print("  [FAILED] applies_when on an undeclared field was accepted")
        failures += 1
    except SystemExit:
        print("  [ok] %-38s -> refused (a gate on an absent field silently disables the row)"
              % "applies_when on an undeclared field")

    extra = 0

    def check(label, cond, why):
        nonlocal failures, extra
        extra += 1
        if cond:
            print("  [ok] %-38s -> %s" % (label, why))
        else:
            print("  [FAILED] %-38s -> %s" % (label, why))
            failures += 1

    from unittest.mock import patch

    # Validate every supported root form and adversarial lists through both actual embedded-key
    # rows. The image extraction/runtime are local fixtures; no Docker or artifact execution runs.
    ed = "a" * 63 + "b"
    other_ed = "a" * 63 + "c"
    p256 = ("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    retired = "b18395a332803151b9cd40a71489a86a96d8bea3ee6a37a45f59dec197bacba7"
    mixed = "root:p256:%s,old:%s,new:ed25519:%s" % (p256, ed, other_ed)
    accepted = [ed, "old:" + ed, "new:ed25519:" + ed, "root:p256:" + p256, mixed,
                "-root-:ed25519:" + ed, ed.upper()]
    rejected = {
        "empty": "", "short": "abc", "nonhex": ed[:-2] + "zz", "padding": " " + ed,
        "newline": ed + "\n", "trailing entry": mixed + ",", "leading entry": "," + mixed,
        "middle entry": ed + ",," + other_ed, "empty ID": ":" + ed,
        "uppercase ID": "Root:" + ed, "invalid ID": "root_1:" + ed,
        "unknown algorithm": "r:rsa:" + ed, "extra field": "r:ed25519:" + ed + ":x",
        "short P-256": "r:p256:" + p256[:-2], "compressed P-256": "r:p256:02" + p256[2:66],
        "unnamed P-256": "p256:" + p256, "nonhex P-256": "r:p256:" + p256[:-2] + "zz",
        "duplicate ID": "r:%s,r:%s" % (ed, other_ed),
        "duplicate key": "r:%s,s:ed25519:%s" % (ed, ed),
        "duplicate case": "r:%s,s:%s" % (ed, ed.upper()),
        "duplicate bare": "%s,r:%s" % (ed, ed),
        "duplicate bare ID": "%s,%s" % (ed, other_ed),
        "duplicate P-256": "r:p256:%s,s:p256:%s" % (p256, p256),
        "retired bare": retired, "retired legacy": "r:" + retired,
        "retired explicit": "r:ed25519:" + retired,
        "retired in list": mixed + ",r:ed25519:" + retired.upper(),
    }
    with tempfile.TemporaryDirectory(prefix="busbar-trust-root-") as fixture:
        ctx = Ctx()
        ctx.exe, ctx.image = os.path.join(fixture, "busbar"), "example.invalid/busbar@sha256:" + "a" * 64
        runtime = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with patch.dict(row_image_release_pubkey.__globals__,
                        _image_ref=lambda _ctx: ctx.image,
                        _binary_out_of_image=lambda *_args: ctx.exe,
                        _docker=lambda *_args: runtime):
            for index, spec in enumerate(accepted):
                ctx.pubkey = spec
                with open(ctx.exe, "wb") as fh:
                    fh.write(b"padding " + spec.encode() + b" padding")
                for row in (row_release_pubkey, row_image_release_pubkey):
                    try:
                        row(ctx)
                        passed = True
                    except (RowFailure, AssertionError):
                        passed = False
                    check("%s valid form %d" % (row.__name__, index), passed,
                          "the entire valid root list is present")
            for label, spec in rejected.items():
                ctx.pubkey = spec
                with open(ctx.exe, "wb") as fh:
                    fh.write(b"padding " + spec.encode() + b" padding")
                for row in (row_release_pubkey, row_image_release_pubkey):
                    try:
                        row(ctx)
                        refused = False
                    except (RowFailure, AssertionError):
                        refused = True
                    check("%s %s" % (row.__name__, label), refused,
                          "malformed or retired roots fail even when embedded")
            ctx.pubkey = mixed
            for label, embedded in (("keyless", "padding"), ("partial list", ed),
                                    ("different list", mixed.replace("root:", "other:"))):
                with open(ctx.exe, "wb") as fh:
                    fh.write(embedded.encode())
                for row in (row_release_pubkey, row_image_release_pubkey):
                    try:
                        row(ctx)
                        refused = False
                    except (RowFailure, AssertionError):
                        refused = True
                    check("%s %s" % (row.__name__, label), refused,
                          "only the complete expected root list satisfies the row")
            # FIX1_RED_START
            third = "a" * 63 + "d"
            for label, embedded, want in (
                    ("extra root before", "extra:%s,%s" % (third, mixed), False),
                    ("extra root after", "%s,extra:%s" % (mixed, third), False),
                    ("extra spaced root after", "%s , extra : ed25519 : %s" % (mixed, third), False),
                    ("a second, longer list", "%s padding %s,%s" % (mixed, mixed, third), False),
                    ("adjoining literals", "entry is empty, " + mixed + ", expected one of", True)):
                with open(ctx.exe, "wb") as fh:
                    fh.write(embedded.encode())
                for row in (row_release_pubkey, row_image_release_pubkey):
                    try:
                        row(ctx)
                        passed = True
                    except (RowFailure, AssertionError):
                        passed = False
                    check("%s %s" % (row.__name__, label), passed == want,
                          "a binary that trusts a further root is refused; adjoining text is not a root")
            # FIX1_RED_END
            with open(ctx.exe, "wb") as fh:
                fh.write(mixed.encode())
            runtime.stderr = "this build embeds no busbar release key"
            try:
                row_image_release_pubkey(ctx)
                refused = False
            except AssertionError:
                refused = True
            check("image runtime refusal remains enforced", refused,
                  "embedded bytes do not override the running program's refusal")

    # FIX1_RED_START
    # ── WHAT THE ARCHIVE, ELF, IMAGE AND PROCESS READERS REFUSE ─────────────────────────────────
    def refuses(call):
        try:
            call()
            return False
        except (RowFailure, AssertionError):
            return True

    with tempfile.TemporaryDirectory(prefix="busbar-archive-members-") as fixture:
        def tar_with(kind):
            path = os.path.join(fixture, "a.tar.gz")
            with tarfile.open(path, "w:gz") as tf:
                for name in ("busbar", "LICENSE", "NOTICE", "THIRD-PARTY-LICENSES"):
                    tf.addfile(tarfile.TarInfo(name))
                if kind is not None:
                    odd = tarfile.TarInfo("x")
                    odd.type, odd.linkname = kind, "busbar"
                    tf.addfile(odd)
            return path

        def zip_with(name, mode):
            path = os.path.join(fixture, "a.zip")
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("busbar.exe", b"x")
                if name is not None:
                    odd = zipfile.ZipInfo(name)
                    odd.external_attr = mode << 16
                    zf.writestr(odd, b"")
            return path

        out = os.path.join(fixture, "out")
        check("a tar of regular files is unpacked", len(extract_archive(tar_with(None), out)) == 4,
              "the control: the four contract members are listed")
        for label, kind in (("symlink", tarfile.SYMTYPE), ("hard link", tarfile.LNKTYPE),
                            ("fifo", tarfile.FIFOTYPE), ("directory", tarfile.DIRTYPE)):
            check("a tar %s member is refused" % label,
                  refuses(lambda: extract_archive(tar_with(kind), out)),
                  "a dropped member would escape the exact-contents comparison")
        check("a zip of regular files is unpacked", extract_archive(zip_with(None, 0), out) == ["busbar.exe"],
              "the control: a member with no unix mode is a regular file")
        for label, name, mode in (("directory", "x/", 0o040755), ("symlink", "x", 0o120777)):
            check("a zip %s member is refused" % label,
                  refuses(lambda: extract_archive(zip_with(name, mode), out)),
                  "a dropped member would escape the exact-contents comparison")

    def elf_requiring(*names):
        """A section-header-only ELF64: a null section, .gnu.version_r and its string table."""
        strings, offsets = b"\0", []
        for name in names:
            offsets.append(len(strings))
            strings += name.encode() + b"\0"
        need = struct.pack("<HHIII", 1, len(names), 0, 16, 0)
        for i, off in enumerate(offsets):
            need += struct.pack("<IHHII", 0, 0, 0, off, 16 if i + 1 < len(names) else 0)
        header = bytearray(64)
        struct.pack_into("<Q", header, 40, 64 + len(need) + len(strings))
        struct.pack_into("<HH", header, 58, 64, 3)
        return (bytes(header) + need + strings + bytes(64)
                + struct.pack("<IIQQQQIIQQ", 0, 0x6FFFFFFE, 0, 0, 64, len(need), 2, 1, 0, 0)
                + struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, 64 + len(need), len(strings), 0, 0, 0, 0))

    check("numeric glibc versions are read",
          _elf_deps(elf_requiring("GLIBC_2.17", "GLIBC_2.2.5")) == ([], ["GLIBC_2.2.5", "GLIBC_2.17"]),
          "the control: the fixture is a readable ELF")
    check("a GLIBC_ABI_ loader feature is refused",
          refuses(lambda: _elf_deps(elf_requiring("GLIBC_2.17", "GLIBC_ABI_DT_RELR"))),
          "DT_RELR needs glibc 2.36 or a backport, which the numeric floor cannot see")

    with tempfile.TemporaryDirectory(prefix="busbar-image-entrypoint-") as fixture:
        ctx = Ctx()
        ctx.image, ctx.work = "example.invalid/busbar@sha256:" + "a" * 64, fixture
        ctx.spec = {"exe": "busbar", "platform": "linux/amd64"}
        ctx.packaged_from = os.path.join(fixture, "packaged")
        with open(ctx.packaged_from, "wb") as fh:
            fh.write(b"binary")

        def docker_showing(entrypoint):
            def docker(cmd, **_kw):
                if cmd[1] == "cp":
                    shutil.copy(ctx.packaged_from, os.path.join(cmd[3], "busbar"))
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=entrypoint if cmd[1] == "inspect" else "", stderr="")
            return docker

        for entrypoint, want in (('["/busbar"]', False), ('["/usr/local/bin/busbar"]', True),
                                 ("null", True)):
            with patch.dict(row_image_matches_packaged_binary.__globals__, run=docker_showing(entrypoint)):
                check("an image with entrypoint %s" % entrypoint,
                      refuses(lambda: row_image_matches_packaged_binary(ctx)) == want,
                      "the binary read out of the image must be the one the image runs")

    ctx = Ctx()
    ctx.exe, ctx.version, given = "unused-artifact", "1.6.0", {}

    def recorded(cmd, **kw):
        given.update(kw)
        return subprocess.CompletedProcess(cmd, 0, stdout="busbar 1.6.0\n", stderr="")

    with patch.object(subprocess, "run", side_effect=recorded):
        row_version_anchored(ctx)
    check("an artifact execution is bounded", given.get("timeout") is not None,
          "a binary that hangs on --version must fail its row")
    # FIX1_RED_END

    # Exercise the row's actual config writer, stopping before any listener or artifact runs.
    # A legacy providers/models-only config must fail this control even if boot is mocked.
    class ConfigWritten(Exception):
        pass

    with tempfile.TemporaryDirectory(prefix="busbar-quickstart-config-") as fixture:
        ctx = Ctx()
        ctx.work, ctx.repo_root, ctx.exe = fixture, ROOT, "unused-artifact"
        with patch.dict(row_quickstart_boots.__globals__,
                        require_free_listener=lambda _listener: None):
            def config_written(*_args, **kwargs):
                kwargs["stdout"].close()
                raise ConfigWritten

            with patch.object(subprocess, "Popen", side_effect=config_written):
                try:
                    row_quickstart_boots(ctx)
                except ConfigWritten:
                    pass
        with open(os.path.join(fixture, "quickstart", "config.yaml"), encoding="utf-8") as fh:
            quickstart = fh.read()
        check("quickstart config declares the mandatory Store",
              re.search(r"(?m)^store:\s*\{\s*module:\s*memory\s*\}\s*$", quickstart) is not None,
              "the actual artifact row supplies the required in-memory Store")
        check("quickstart still tests the documented default listener",
              re.search(r"(?m)^listen:", quickstart) is None,
              "listen remains omitted so the boot row proves the default 0.0.0.0:8080")

    # ── THE PLUGIN PROBE'S VERDICT, BOTH STATES, BOTH WAYS ───────────────────────────────────────
    # The row itself needs a real artifact; its JUDGE does not. A `refused` probe must accept the
    # named refusal and refuse a binary that loads the 1.5.x plugin (the legacy-loading RED arm), a
    # refusal that does not name the rebuild, and a probe that names no refusal at all.
    refused_probe = {"repo": "r", "tag": "t", "expect_status": "refused",
                     "expect_refusal": ["abi_version 2 is not supported for kind 'store'",
                                        "rebuild the plugin against the 1.6.0 SDK"]}
    refusal_row = ("p.tar.gz - - - - INVALID INVALID: manifest abi_version 2 is not supported for "
                   "kind 'store' by this binary (supported range v4..=v4) — rebuild the plugin "
                   "against the 1.6.0 SDK")
    loaded_row = "p.tar.gz busbar-store-sqlite-plugin sqlite store 1.0.4 first-party ready"
    check("a refused probe accepts the named refusal",
          judge_probe_row(refused_probe, refusal_row) is None,
          "the 1.5.x plugin refused at the ABI check, naming the rebuild")
    check("a refused probe refuses a loaded plugin",
          judge_probe_row(refused_probe, loaded_row) is not None,
          "RED arm: a binary that loads a 1.5.x JSON-contract plugin is loading legacy")
    check("a refused probe refuses an unnamed refusal",
          judge_probe_row(refused_probe, refusal_row.split(" — ")[0]) is not None,
          "a refusal that does not name the rebuild is not the named refusal")
    check("a refused probe naming nothing is refused",
          judge_probe_row(dict(refused_probe, expect_refusal=[]), refusal_row) is not None,
          "an empty expect_refusal would pass any INVALID row")
    ready_probe = {"repo": "r", "tag": "t", "expect_status": "ready", "expect_signature": "first-party"}
    check("a ready probe accepts a ready first-party row",
          judge_probe_row(ready_probe, loaded_row) is None
          and judge_probe_row(ready_probe, refusal_row) is not None,
          "the `ready` state is still judged, both ways, for the day a 1.6.0 plugin is published")
    real_probe = json.load(open(targets_path, encoding="utf-8"))["plugin_probe"]
    real_ready = "%s.tar.gz %s %s store %s %s ready" % (
        real_probe["repo"], real_probe["repo"], real_probe.get("alias", "probe"),
        real_probe["tag"], real_probe.get("expect_signature", "first-party"))
    if real_probe.get("expect_status") == "ready":
        real_ok, real_bad = real_ready, refusal_row
    else:
        real_ok, real_bad = refusal_row, real_ready
    check("the real probe's state is judged",
          judge_probe_row(real_probe, real_ok) is None
          and judge_probe_row(real_probe, real_bad) is not None,
          "release-targets.json's supported probe state is judged in both directions")

    # ── A TYPE THAT DRIFTED IS REFUSED, NOT QUIETLY NON-MATCHED ──────────────────────────────────
    # The undeclared-FIELD case above is the loud half; this is the silent half. `published: true`
    # becoming `published: "true"` in release-targets.json is a well-formed file that switches
    # first_party_plugin, attestation and pgo_applied off for that target -- the rows that catch the
    # aarch64 embedded-key defect and the PGO proof -- while the run still prints PASS on the rows
    # that survived. Planted against the real targets file: 9 applicable rows became 6 and nothing
    # complained. Both directions are proven, because a guard that refuses everything is not a guard.
    def applies_verdict(want, declared):
        try:
            return "matches" if applies({"id": "x", "applies_when": {"published": want}},
                                        {"target": "t", "published": declared}) else "off"
        except SystemExit:
            return "refused"

    check("a bool that became a string is refused",
          applies_verdict(True, "true") == "refused",
          "a well-formed type drift must not switch a row off in the green direction")
    check("a matching bool still matches",
          applies_verdict(True, True) == "matches",
          "the guard must not reject the declarations every target actually carries")
    check("an honestly non-matching bool still gates",
          applies_verdict(True, False) == "off",
          "published:false must still switch a published-only row off, as a real exemption")

    # ── THE COVERAGE REPORT DISCRIMINATES ────────────────────────────────────────────────────────
    # Set equality is satisfied by the real contract and always has been. The five image rows used
    # to be executed by nothing, and this case asserted exactly that. the removed release-stage.yml's
    # `verify-image` job now runs them against the staged digest, so the assertion is INVERTED
    # rather than deleted: the report must say they are covered. Deleting it would have left the
    # report free to drift back to crying gap over a closed gap, which trains a reader to ignore
    # the one output whose job is to say a check never ran. The negative case below keeps the other
    # direction honest.
    real_contract = json.load(open(DEFAULT_CONTRACT, encoding="utf-8"))
    real_targets = json.load(open(DEFAULT_TARGETS, encoding="utf-8"))
    real_rows = _assert_contract_is_whole(real_contract)
    cov = row_coverage(real_rows, real_targets)
    image_rows = sorted(r["id"] for r in real_rows
                        if (r.get("applies_when") or {}).get("kind") == "image")
    check("the image rows are covered, not named as gaps",
          image_rows and not (set(image_rows) & set(cov["gaps"]))
          and all(cov["rows"][r]["covered_by"] for r in image_rows),
          "release-stage.yml's verify-image runs them against the staged digest; covered by %s"
          % ", ".join(sorted({t for r in image_rows for t in cov["rows"][r]["covered_by"]})))
    # THE OTHER DIRECTION, on the same rows: remove the image targets and the same five rows must be
    # reported as gaps again. A report that can only ever say "covered" is not a report.
    imageless = {"targets": [t for t in real_targets["targets"] if t.get("kind") != "image"]}
    check("a row whose targets all disappeared IS named as a gap",
          set(image_rows) <= set(row_coverage(real_rows, imageless)["gaps"]),
          "with no kind:image target left, the five image rows are executed by nothing and say so")
    check("a covered row is NOT named as a gap",
          "release_pubkey" not in cov["gaps"] and cov["rows"]["release_pubkey"]["covered_by"],
          "release_pubkey runs on %d verified target(s)" % len(cov["rows"]["release_pubkey"]["covered_by"]))
    synthetic = {"targets": [dict(t, published=True) for t in real_targets["targets"]]}
    check("publishing every target closes every gap",
          not row_coverage(real_rows, synthetic)["gaps"],
          "the report tracks what the pipeline verifies rather than asserting a fixed answer")

    # ── ZERO APPLICABLE ROWS IS NOT A PASS ───────────────────────────────────────────────────────
    # `main()` printed "PASS: all 0 applicable contract rows hold" and returned 0 for any target
    # whose declaration stopped matching every `applies_when`. Driven end-to-end through main(),
    # against a targets file carrying one target with an unrecognised kind, so the case covers the
    # real exit path and not a re-implementation of it.
    tmpdir = tempfile.mkdtemp(prefix="busbar-verify-selftest-")
    try:
        bogus = os.path.join(tmpdir, "targets.json")
        base = dict(real_targets["targets"][0])
        base.update({"target": "ghost-target", "kind": "no-such-kind", "published": False})
        with open(bogus, "w", encoding="utf-8") as fh:
            json.dump(dict(real_targets, targets=real_targets["targets"] + [base]), fh)
        rc = "no-exit"
        try:
            main(["--target", "ghost-target", "--version", "9.9.9", "--targets", bogus])
        except SystemExit as exc:
            rc = str(exc)
        check("a target no row applies to is refused",
              rc != "no-exit" and "Zero rows is not a pass" in rc,
              "an artifact nothing asserts anything about must not exit 0; got: %s" % str(rc)[:90])
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # ── THE COVERAGE GATE IS REACHABLE FROM THE INVOCATION CI MAKES ─────────────────────────────
    # coverage_main() returned 1 on a gap, and nothing called it: every workflow mention of
    # `--coverage` is a comment. So this self-test — which the removed ci.yml does run — runs that SAME function
    # over the contract and targets it was handed, and a gap fails the self-test.
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        gate_rc = coverage_main(["--coverage", "--targets", targets_path, "--contract", contract_path])
    gaps_seen = [ln.split()[1] for ln in buf.getvalue().splitlines() if ln.startswith("GAP ")]
    if gate_rc != 0:
        print(buf.getvalue())
    check("every declared row is executed somewhere",
          gate_rc == 0,
          "coverage gate over %s x %s: %s"
          % (os.path.basename(contract_path), os.path.basename(targets_path),
             "no gap" if gate_rc == 0 else "GAP(s): " + ", ".join(gaps_seen)))
    # THE OTHER DIRECTION, through the real CLI: the very command CI runs, handed a targets file with
    # the image targets removed, must exit non-zero naming the image rows as gaps. Run as a child
    # process so it is the CLI's exit code being judged, not a function's return value. The child is
    # told not to recurse into this case.
    if os.environ.get("VERIFY_ARTIFACT_SELFTEST_NESTED") != "1":
        gapdir = tempfile.mkdtemp(prefix="busbar-verify-coverage-")
        try:
            imageless_path = os.path.join(gapdir, "targets.json")
            with open(imageless_path, "w", encoding="utf-8") as fh:
                json.dump(dict(real_targets, targets=[t for t in real_targets["targets"]
                                                      if t.get("kind") != "image"]), fh)
            child = subprocess.run(
                [sys.executable, os.path.abspath(__file__), "--selftest", "--targets", imageless_path],
                capture_output=True, text=True, timeout=300,
                env=dict(os.environ, VERIFY_ARTIFACT_SELFTEST_NESTED="1"))
            named = all(("GAP      " + r) in child.stdout for r in image_rows)
            check("--selftest refuses a contract with a gap",
                  child.returncode != 0 and named,
                  "with the image targets removed, `--selftest` exited %d and %s the image rows as GAPs"
                  % (child.returncode, "named" if named else "did NOT name"))
        finally:
            shutil.rmtree(gapdir, ignore_errors=True)

    total = len(cases) + 1 + extra
    if failures:
        print("\nSELF-TEST FAILED: %d of %d checks did not hold" % (failures, total), file=sys.stderr)
        return 1
    print("\nself-test: %d checks, all hold" % total)
    return 0


def coverage_main(argv) -> int:
    """`--coverage`: report which declared rows nothing executes, and exit non-zero on a gap.

    Separate from the per-artifact run because it is a question about the PIPELINE, not about an
    artifact: it needs no archive, no image and no runner, so it can run in the same cheap lint job
    that already runs --selftest. Exits 1 on a gap so it can be adopted as a gate by a workflow.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--coverage", action="store_true")
    ap.add_argument("--targets", default=DEFAULT_TARGETS)
    ap.add_argument("--contract", default=DEFAULT_CONTRACT)
    a = ap.parse_args(argv)
    contract = json.load(open(a.contract, encoding="utf-8"))
    targets = json.load(open(a.targets, encoding="utf-8"))
    rows = _assert_contract_is_whole(contract)
    cov = row_coverage(rows, targets)
    print("=== artifact-contract coverage ===")
    print("verified targets (published:true): %s\n" % ", ".join(cov["verified_targets"]))
    for rid in [r["id"] for r in rows]:
        info = cov["rows"][rid]
        verdict = "COVERED" if info["covered_by"] else "GAP"
        print("%-8s %-36s %s" % (verdict, rid, ", ".join(info["covered_by"] or info["applies_to"]) or "-"))
    print_coverage_gaps(cov, a.contract)
    return 1 if cov["gaps"] else 0


def main(argv=None) -> int:
    args_now = argv if argv is not None else sys.argv[1:]
    if "--selftest" in args_now:
        sp = argparse.ArgumentParser()
        sp.add_argument("--selftest", action="store_true")
        sp.add_argument("--targets", default=DEFAULT_TARGETS)
        sp.add_argument("--contract", default=DEFAULT_CONTRACT)
        sa = sp.parse_args(args_now)
        return selftest(sa.contract, sa.targets)
    if "--coverage" in args_now:
        return coverage_main(args_now)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--selftest", action="store_true",
                    help="prove the contract-wholeness guards discriminate, then exit")
    ap.add_argument("--coverage", action="store_true",
                    help="report which declared contract rows the pipeline executes against "
                         "nothing, and exit non-zero if any. Needs no artifact.")
    ap.add_argument("--archive", default="", help="the artifact AS DOWNLOADED FROM THE RELEASE")
    ap.add_argument("--target", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--pubkey", default=os.environ.get("BUSBAR_RELEASE_PUBKEY", ""))
    ap.add_argument("--plugin", default="", help="the signed first-party plugin tarball for this target")
    ap.add_argument("--packaged-from", default="",
                    help="for an image target, the linux-gnu binary the single build path produced "
                         "for this platform (its packaged_into row). The image must contain exactly "
                         "these bytes.")
    ap.add_argument("--dropin-plugin", default="",
                    help="the unsigned stub plugin tarball scripts/release/dropin-probe.sh built for "
                         "this target; dropin_loads and image_dropin_loads boot on it.")
    ap.add_argument("--image", default="",
                    help="DIGEST-PINNED image reference for an image target. A tag is a moving "
                         "pointer, so verifying one proves something about whatever that name meant "
                         "at the moment of the pull; the digest is the artifact.")
    ap.add_argument("--evidence", default="", help="directory holding this build's evidence files")
    ap.add_argument("--provenance-directory", default="", help="complete downloaded release inventory and subjects")
    ap.add_argument("--provenance-inventory-sha256", default="", help="independently approved release inventory digest")
    ap.add_argument("--provenance-trust", default="", help="operator-controlled GitLab-native Sigstore trust configuration")
    ap.add_argument("--provenance-trust-sha256", default="", help="independently approved trust configuration digest")
    ap.add_argument("--repo", default="GetBusbar/busbar")
    ap.add_argument("--repo-root", default=ROOT)
    ap.add_argument("--targets", default=DEFAULT_TARGETS)
    ap.add_argument("--contract", default=DEFAULT_CONTRACT)
    ap.add_argument(
        "--rows",
        default="",
        help="LOCAL USE ONLY: run only these row ids. The verdict is PARTIAL and the exit code is "
             "2, never 0, so it can never be wired in as a pass.",
    )
    a = ap.parse_args(argv)

    contract = json.load(open(a.contract, encoding="utf-8"))
    targets = json.load(open(a.targets, encoding="utf-8"))
    rows = _assert_contract_is_whole(contract)

    specs = {t["target"]: t for t in targets["targets"]}
    if a.target not in specs:
        raise SystemExit(
            "target %r is not declared in %s. The verify matrix is enumerated from that file, so an "
            "undeclared target is an artifact nothing produced or nothing owes."
            % (a.target, a.targets)
        )
    spec = specs[a.target]

    applicable = [r for r in rows if applies(r, spec)]

    # ── THE APPLICABLE-ROW FLOOR ────────────────────────────────────────────────────────────────
    #
    # `_assert_contract_is_whole` floors the DECLARED rows, which stops a truncated contract file.
    # It says nothing about how many of them apply HERE, and the final line of this program was
    #
    #     print("\nPASS: all %d applicable contract rows hold for %s." % (len(applicable), target))
    #
    # which, with `applicable == []`, prints "PASS: all 0 applicable contract rows hold" and returns
    # 0. Every `applies_when` gate is `spec[key] != want`, so ONE stale field in a target's row —
    # `kind` renamed, `published` moved to a string, a new target added without `kind` at all (which
    # raises, correctly) or with a `kind` nothing matches (which does not) — switches every row off
    # for that target and the verifier reports a clean pass on bytes it never opened. That is the
    # same shape as the vacuous-green the release gate is built to refuse, in the one program whose
    # whole purpose is to say an artifact is sound.
    #
    # The floor is per-KIND and derived from the contract itself, so it tracks the file: a target
    # must be matched by at least as many rows as its own kind declares. Nothing to keep in sync,
    # and it cannot be satisfied by a contract that shrank, because the declared floor above runs
    # first.
    kind = spec.get("kind")
    kind_rows = [r for r in rows if (r.get("applies_when") or {}).get("kind") == kind]
    if not applicable:
        raise SystemExit(
            "NO contract row applies to target %r (kind=%r). Zero rows is not a pass: this program\n"
            "would have printed \"all 0 applicable contract rows hold\" and exited 0 without opening\n"
            "the artifact. Either the target's declaration in %s lost a field every row gates on, or\n"
            "the contract has no row for kind %r at all. Fix one of those; do not ship on silence."
            % (a.target, kind, a.targets, kind)
        )
    if kind_rows and len(applicable) < 2:
        raise SystemExit(
            "only %d contract row(s) apply to target %r (kind=%r), out of %d declared for that kind:\n"
            "  applicable: %s\n  declared for this kind: %s\n"
            "A single row is not a contract. This almost always means an `applies_when` field in the\n"
            "target's own declaration drifted (a renamed key, a bool that became a string), which\n"
            "switches rows OFF silently and in the green direction."
            % (len(applicable), a.target, kind, len(kind_rows),
               [r["id"] for r in applicable], [r["id"] for r in kind_rows])
        )

    # ── THE COVERAGE GAP, NAMED ON EVERY RUN ────────────────────────────────────────────────────
    # Not fatal here — this leg's job is its own artifact, and failing it for a gap somewhere else
    # would be blaming the wrong bytes. But it is printed, by name, on every single run, so "the
    # artifact contract passed" can never be read as "the artifact contract was checked".
    coverage = row_coverage(rows, targets)

    selected = applicable
    if a.rows:
        want = {s.strip() for s in a.rows.split(",") if s.strip()}
        unknown = sorted(want - {r["id"] for r in applicable})
        if unknown:
            raise SystemExit("--rows names %s, which do not apply to %s" % (unknown, a.target))
        selected = [r for r in applicable if r["id"] in want]

    work = tempfile.mkdtemp(prefix="busbar-verify-artifact-")
    ctx = Ctx()
    ctx.archive, ctx.target, ctx.version = os.path.abspath(a.archive), a.target, a.version
    ctx.pubkey, ctx.repo, ctx.spec, ctx.targets = a.pubkey, a.repo, spec, targets
    ctx.plugin = os.path.abspath(a.plugin) if a.plugin else ""
    ctx.image = a.image
    ctx.packaged_from = a.packaged_from
    ctx.dropin_plugin = os.path.abspath(a.dropin_plugin) if a.dropin_plugin else ""
    ctx.contract_rows = {r["id"]: r for r in rows}
    ctx.evidence = os.path.abspath(a.evidence) if a.evidence else ""
    ctx.repo_root, ctx.work = os.path.abspath(a.repo_root), work
    ctx.provenance_directory = a.provenance_directory
    ctx.provenance_inventory_sha256 = a.provenance_inventory_sha256
    ctx.provenance_trust = a.provenance_trust
    ctx.provenance_trust_sha256 = a.provenance_trust_sha256

    print("=== artifact contract: %s ===" % a.target)
    print("archive : %s" % ctx.archive)
    print("runner  : %s (%s)" % (spec["runner"], sys.platform))
    print("rows    : %d applicable of %d declared\n" % (len(applicable), len(rows)))
    print_coverage_gaps(coverage, a.contract)
    print("")

    # Unpacking is a precondition of most rows, so it happens once and its own assertions live in
    # `archive_shape`. A failure here is reported as that row rather than as a crash.
    unpack = os.path.join(work, "unpack")
    os.makedirs(unpack, exist_ok=True)
    ctx.members, unpack_error = [], None
    # An IMAGE has no archive to unpack: its rows address it by digest and run it. Guarding on the
    # target's own declared `kind` rather than on "did an --archive happen to be passed" keeps the
    # decision in release-targets.json, where every other per-class difference already lives.
    if spec.get("kind") == "image":
        pass
    else:
        try:
            ctx.members = extract_archive(ctx.archive, unpack)
        except (RowFailure, tarfile.TarError, zipfile.BadZipFile, OSError) as exc:
            unpack_error = "the archive could not be unpacked: %s" % exc
    ctx.exe = os.path.join(unpack, spec["exe"])
    if os.path.exists(ctx.exe):
        os.chmod(ctx.exe, 0o755)

    failures, results = [], []
    for row in selected:
        try:
            if unpack_error:
                raise RowFailure(unpack_error)
            note = CHECKS[row["id"]](ctx)
            results.append((row["id"], "PASS", note))
        except RowFailure as exc:
            results.append((row["id"], "FAIL", str(exc)))
            failures.append(row["id"])
        except Exception as exc:  # a crashing check is a failing check, never a skipped one
            results.append((row["id"], "FAIL", "%s: %s" % (type(exc).__name__, exc)))
            failures.append(row["id"])

    for rid, verdict, note in results:
        print("%-4s %-20s %s" % (verdict, rid, note.splitlines()[0] if note else ""))
        if verdict == "FAIL":
            for line in note.splitlines()[1:]:
                print("       %s" % line)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### artifact contract - `%s`\n\n| row | verdict |\n| --- | --- |\n" % a.target)
            for rid, verdict, _ in results:
                fh.write("| `%s` | %s |\n" % (rid, verdict))
            # The gap belongs in the SUMMARY too, not only in a log nobody opens. A summary that
            # lists nine green rows and says nothing about the five that never ran is the reading a
            # human takes away, and it is wrong.
            for rid in coverage["gaps"]:
                fh.write("| `%s` | **GAP — executed by nothing** |\n" % rid)
            fh.write("\n")
            if coverage["gaps"]:
                fh.write(
                    "> **%d declared contract row(s) are executed by no verified target**: `%s`. "
                    "They are declared and implemented, so set equality passes; nothing runs them. "
                    "See `scripts/verify-artifact.py --coverage`.\n\n"
                    % (len(coverage["gaps"]), "`, `".join(coverage["gaps"]))
                )

    shutil.rmtree(work, ignore_errors=True)

    if a.rows:
        print(
            "\nPARTIAL: %d of %d applicable rows were run because --rows was passed. This verdict "
            "is never green." % (len(selected), len(applicable))
        )
        return 2
    if failures:
        print(
            "\n::error::ARTIFACT CONTRACT FAILED for %s: %s. The contract is 100%% or 0%% -- this "
            "artifact must not ship, and neither must the release it belongs to."
            % (a.target, ", ".join(failures))
        )
        return 1
    # The verdict says what it verified AND what nobody verified. "PASS" on its own reads as "the
    # contract holds", and the contract does not hold — five of its rows have never been run.
    print("\nPASS: all %d applicable contract rows hold for %s (of %d declared)."
          % (len(applicable), a.target, len(rows)))
    if coverage["gaps"]:
        print("      NOT a statement about %d declared row(s) that NOTHING executes: %s. See --coverage."
              % (len(coverage["gaps"]), ", ".join(coverage["gaps"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
