"""Package public Git-index files only; never include runtime data or secrets."""
from __future__ import annotations

import hashlib
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.1.0"


def main():
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    names = [x.decode("utf-8") for x in listed.split(b"\0") if x]
    if not names:
        raise SystemExit("Git index is empty. Review public files and run git add before packaging.")
    for name in names:
        path = Path(name)
        forbidden = {"runtime", "secrets", ".git", ".venv", "__pycache__", "发布包"}
        if (not (ROOT / path).resolve().is_relative_to(ROOT) or forbidden.intersection(path.parts)
                or path.suffix in {".key", ".pem", ".token"} or name == "config/site.toml"):
            raise SystemExit("Refusing a private or generated path in the index: " + name)
    output = ROOT / "发布包"
    output.mkdir(exist_ok=True)
    archive = output / f"armguard-ot-{VERSION}-source.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        for name in sorted(names):
            package.write(ROOT / name, f"armguard-ot-{VERSION}/" + name)
    wheel = ROOT / "runtime" / "wheels" / f"armguard_ot-{VERSION}-py3-none-any.whl"
    if wheel.exists():
        (output / wheel.name).write_bytes(wheel.read_bytes())
    artifacts = sorted([*output.glob("*.zip"), *output.glob("*.whl")])
    sums = []
    for artifact in artifacts:
        sums.append(hashlib.sha256(artifact.read_bytes()).hexdigest() + "  " + artifact.name)
    (output / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="ascii")
    print(f"Packaged {len(names)} public files: {archive}")
    for line in sums:
        print(line)


if __name__ == "__main__":
    main()
