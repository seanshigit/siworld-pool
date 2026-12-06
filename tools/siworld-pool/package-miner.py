"""Assemble one SIWORLD pool miner release and its SHA-256 checksum."""
import argparse
import hashlib
from pathlib import Path
import shutil
import tarfile
import tempfile
import zipfile


TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[1]
PLATFORMS = ("linux-amd64", "linux-arm64", "macos-amd64", "macos-arm64", "windows-amd64")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=PLATFORMS)
    parser.add_argument("hash_cli", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    windows = args.platform == "windows-amd64"
    suffix = ".exe" if windows else ""
    launcher = "start.cmd" if windows else "start.sh"
    binary = f"siworld-pool-hash{suffix}"
    args.output.mkdir(parents=True, exist_ok=True)
    extension = ".zip" if windows else ".tar.gz"
    archive = args.output / f"siworld-pool-miner-{args.platform}{extension}"
    sources = {
        binary: args.hash_cli, launcher: TOOLS / launcher, "launch.py": TOOLS / "launch.py",
        "mine.py": TOOLS / "mine.py", "pool.py": TOOLS / "pool.py",
        "fees.py": TOOLS / "fees.py",
        "LICENSE": ROOT / "LICENSE", "NOTICE": ROOT / "NOTICE",
        "LICENSE-RandomX.txt": ROOT / "crates/randomx-pow/vendor/randomx/LICENSE",
    }
    with tempfile.TemporaryDirectory() as temporary:
        staging = Path(temporary)
        for name, source in sources.items():
            destination = staging / name
            shutil.copyfile(source, destination)
            destination.chmod(0o755 if name in (launcher, binary) else 0o644)
        manifest = "".join(
            f"{hashlib.sha256((staging / name).read_bytes()).hexdigest()}  {name}\n"
            for name in sorted(sources)
        )
        (staging / "SHA256SUMS").write_text(manifest, encoding="ascii", newline="\n")
        files = sorted(staging.iterdir())
        if windows:
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as packed:
                for file in files:
                    packed.write(file, file.name)
        else:
            with tarfile.open(archive, "w:gz") as packed:
                for file in files:
                    packed.add(file, file.name)
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_name(archive.name + ".sha256").write_text(
        f"{checksum}  {archive.name}\n", encoding="ascii", newline="\n",
    )
    print(archive)


if __name__ == "__main__":
    main()
