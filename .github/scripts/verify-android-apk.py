"""Run from the repository root. Fail closed if any packaged ABI or asset regresses."""

from pathlib import Path
import os
import subprocess
import sys
import tempfile
import zipfile


ABIS = ("arm64-v8a", "x86_64", "armeabi-v7a", "x86")
REQUIRED = ("libdiag-helper.so", "libsqlcipher.so")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check_elf(apk):
    members = [entry for entry in apk.infolist() if entry.filename.endswith(".so")]
    expected = {f"lib/{abi}/{name}" for abi in ABIS for name in REQUIRED}
    missing = expected.difference(entry.filename for entry in members)
    require(not missing, f"Missing libraries: {sorted(missing)}")
    total = 0
    with tempfile.TemporaryDirectory(dir="app/build") as work:
        library = Path(work) / "check.so"
        for entry in members:
            name = entry.filename
            require(entry.compress_type == zipfile.ZIP_STORED, f"Compressed library: {name}")
            library.write_bytes(apk.read(entry))
            report = subprocess.check_output(
                ["readelf", "-lW", library], text=True, env={**os.environ, "LC_ALL": "C"}
            )
            loads = [line.split() for line in report.splitlines() if line.lstrip().startswith("LOAD ")]
            require(loads, f"No ELF LOAD segments: {name}")
            for fields in loads:
                offset, addr, align = (int(fields[index], 16) for index in (1, 2, -1))
                require(align >= 16384 and align & (align - 1) == 0, f"Bad alignment: {name} {fields}")
                require((addr - offset) % align == 0, f"Incongruent LOAD: {name} {fields}")
            total += len(loads)
            print(name, "LOAD p_align:", *(fields[-1] for fields in loads))
    print(f"Checked {total} LOAD segments across {len(members)} libraries")


def check_assets(apk, tests):
    for name in ("us_towers.csv.gz", "ca_towers.csv.gz", "THIRD_PARTY_NOTICES.md"):
        source = Path(name) if name.endswith(".md") else Path("app/src/main/assets") / name
        require(apk.read(f"assets/{name}") == source.read_bytes(), f"Asset changed: {name}")
    schemas = list(Path("app/schemas").glob("*/*.json"))
    require(schemas, "No exported Room schemas found")
    for schema in schemas:
        member = "assets/" + schema.relative_to("app/schemas").as_posix()
        require(member not in apk.namelist(), f"Test schema shipped in app: {member}")
        require(tests.read(member) == schema.read_bytes(), f"Incorrect test schema: {member}")
    print(f"Tower bundles and notices match. Verified {len(schemas)} test-only Room schemas.")


if __name__ == "__main__":
    with zipfile.ZipFile(sys.argv[1]) as apk, zipfile.ZipFile(sys.argv[2]) as tests:
        check_elf(apk)
        check_assets(apk, tests)
