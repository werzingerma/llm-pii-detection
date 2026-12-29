"""Check tracked files and notebook output without printing private content."""

import json
import subprocess
from pathlib import Path


def tracked(*args):
    data = subprocess.check_output(["git", "ls-files", "-z", *args])
    return [Path(name) for name in data.decode().split("\0") if name]


def main():
    errors = []
    for path in tracked("--cached", "--ignored", "--exclude-from=.gitignore"):
        errors.append(f"{path}: lokale Datei im Git-Index")
    for path in tracked("*.ipynb"):
        notebook = json.loads(path.read_text(encoding="utf-8"))
        if any(
            cell.get("outputs") or cell.get("attachments") for cell in notebook["cells"]
        ):
            errors.append(f"{path}: Ausgaben und Anhänge vor dem Commit entfernen")
        if "widgets" in notebook.get("metadata", {}):
            errors.append(f"{path}: gespeicherte Widget-Daten entfernen")
    if errors:
        raise SystemExit("\n".join(errors))
    print("Keine ignorierten Dateien oder gespeicherten Notebook-Ausgaben gefunden.")


if __name__ == "__main__":
    main()
