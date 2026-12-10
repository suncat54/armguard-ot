"""Read-only delivery checks, plus the explicitly mocked Windows launcher."""
from __future__ import annotations

import os
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if "id" in values:
            self.ids.add(values["id"])
        if tag == "a" and "href" in values:
            self.links.append(values["href"])


def main():
    missing = []
    markdown_files = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]
    for document in markdown_files:
        for link in re.findall(r"\[[^]]*\]\(([^)]+)\)", document.read_text(encoding="utf-8")):
            if not link.startswith(("https://", "http://", "#")):
                if not (document.parent / link.split("#")[0]).exists():
                    missing.append((str(document.relative_to(ROOT)), link))
    pages = list(ROOT.glob("*.html"))
    if len(pages) != 1:
        raise SystemExit("Expected exactly one generated HTML manual")
    parser = Page()
    parser.feed(pages[0].read_text(encoding="utf-8"))
    for link in parser.links:
        if link.startswith("#") and link[1:] not in parser.ids:
            missing.append((pages[0].name, link))
        elif not link.startswith(("https://", "http://", "#")) and not (ROOT / link).exists():
            missing.append((pages[0].name, link))
    if missing:
        raise SystemExit("Missing local links: " + repr(missing))
    print(f"Document links: OK ({len(markdown_files)} Markdown documents, {len(parser.ids)} HTML sections)")
    if os.name == "nt":
        launchers = [path for path in ROOT.glob("*.cmd") if "python -m armguard demo" in path.read_text(encoding="utf-8")]
        if len(launchers) != 1:
            raise SystemExit("Expected one mock demo launcher")
        result = subprocess.run(["cmd.exe", "/d", "/c", str(launchers[0])], input=b"\n", capture_output=True,
                                cwd=ROOT, timeout=15)
        print("Windows mock demo launcher exit:", result.returncode)
        print(result.stdout.decode("utf-8", errors="replace"))
        if result.returncode:
            raise SystemExit(result.stderr.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
