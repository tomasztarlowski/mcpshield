"""Reproduce the two package archives and verify all three release downloads."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile


def gz(raw: bytes) -> bytes:
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9) as f:
        f.write(raw)
    return output.getvalue()


def source_archive(data: bytes, root: str) -> bytes:
    # Preserve files while making ownership and member timestamps reproducible.
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as src:
        with tarfile.open(fileobj=result, mode="w:", format=tarfile.USTAR_FORMAT) as dst:
            seen = set()
            for item in sorted(src, key=lambda member: member.name):
                name = item.name
                if (
                    not (name == root or name.startswith(root + "/"))
                    or set(name.split("/")) & {"", ".", ".."}
                    or "\\" in name
                    or name in seen
                    or not (item.isfile() or item.isdir())
                    or item.linkname
                ):
                    raise ValueError("Unexpected source distribution entry")
                seen.add(name)
                header = tarfile.TarInfo(name)
                header.type = tarfile.DIRTYPE if item.isdir() else tarfile.REGTYPE
                header.mode = 0o755 if item.isdir() else 0o644
                header.size = item.size if item.isfile() else 0
                header.mtime = 1797465600
                dst.addfile(header, src.extractfile(item) if item.isfile() else None)
    return gz(result.getvalue())


def verify() -> None:
    version = json.loads(Path("node/package.json").read_bytes())["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a stable release")
    root = "mcpshield_dev-" + version
    base = Path("dist")
    wheel = base / "pypi" / (root + "-py3-none-any.whl")
    sdist = base / "pypi" / (root + ".tar.gz")
    npm = base / "npm" / ("mcpshield-dev-" + version + ".tgz")
    files = {wheel, sdist, npm}
    if {p for p in base.rglob("*") if not p.is_dir() or p.is_symlink()} != files:
        raise ValueError("Expected exactly three release files")
    if any(p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("Expected regular files")

    # Different Node builds can compress an identical tar stream differently.
    payloads = {
        wheel: wheel.read_bytes(),
        sdist: source_archive(sdist.read_bytes(), root),
        npm: gz(gzip.decompress(npm.read_bytes())),
    }
    expected = json.loads(Path(".github/release-sha256.json").read_bytes())
    actual = {p.name: hashlib.sha256(data).hexdigest() for p, data in payloads.items()}
    if actual != expected:
        raise ValueError("Rebuilt packages differ from the approved release")
    for path in (sdist, npm):
        path.write_bytes(payloads[path])
    for path in sorted(files):
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected[path.name]:
            raise ValueError("Package changed during verification")
        print(expected[path.name], path.name)


if __name__ == "__main__":
    verify()
