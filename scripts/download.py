"""Fetch HTTP DATASET CSIC 2010 (Torrano Giménez, Pérez Villegas &
Álvarez Marañón, Spanish Research Council) into data/.

The official site no longer answers, so this pulls the three original
files from a public GitHub mirror, pinned to one commit, and checks each
file's SHA-256 so the data cannot silently change.
"""

import hashlib
import pathlib
import urllib.request

COMMIT = "424c6e1c1951570473d9d6c0227eaaac6fdd6d02"
BASE = ("https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/"
        f"{COMMIT}/OriginalDataSets/csic_2010/")
FILES = {
    "normalTrafficTraining.txt": "d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63",
    "normalTrafficTest.txt": "f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089",
    "anomalousTrafficTest.txt": "12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046",
}
DATA = pathlib.Path(__file__).resolve().parent.parent / "data"


def main() -> None:
    DATA.mkdir(exist_ok=True)
    for name, digest in FILES.items():
        path = DATA / name
        if not path.exists():
            print(f"downloading {name}")
            urllib.request.urlretrieve(BASE + name, path)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            path.unlink()
            raise SystemExit(f"{name}: checksum mismatch ({actual}); deleted, try again")
        print(f"ok {name}")


if __name__ == "__main__":
    main()
