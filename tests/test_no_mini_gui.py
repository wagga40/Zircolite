"""The Zircolite Viewer replaced the Mini-GUI; nothing Zircolite ships may still offer the old one."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent

# What ships or documents the product. The viewer's own sources and build are new and cannot mention the
# old GUI. The published docs are the files of docs/ and its pictures: other folders there are local notes.
DOCS = [f"docs/{page.name}" for page in (ROOT / "docs").iterdir() if page.is_file()]
SHIPPED = ["README.md", *DOCS, "docs/pics", "config", "templates", "zircolite", "tools", "Taskfile.yml", "Dockerfile",
           ".dockerignore", ".github", ".forgejo", "Zircolite.spec"]
OLD = re.compile(r"mini-?gui|zircogui|exportForZircoGui|ZircoliteGuiGenerator|gui_dev", re.IGNORECASE)


def shipped_files():
    for name in SHIPPED:
        path = ROOT / name
        if path.is_file():
            yield path
        elif path.is_dir():
            yield from (p for p in path.rglob("*") if p.is_file() and p.suffix not in {".png", ".jpg", ".webp", ".gz", ".wasm", ".zip"})


def test_nothing_shipped_mentions_the_mini_gui():
    found = []
    for path in shipped_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        found += [f"{path.relative_to(ROOT)}:{n}" for n, line in enumerate(text.splitlines(), 1) if OLD.search(line)]
    assert found == [], "the Mini-GUI was replaced by the Zircolite Viewer; update these lines"
