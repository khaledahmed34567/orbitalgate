"""The landing page and playground: one self-contained HTML document."""
from pathlib import Path

PAGE = (Path(__file__).resolve().parent / "landing.html").read_text(encoding="utf-8")
