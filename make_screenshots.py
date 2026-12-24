"""Takes three 3:2 screenshots of the web demo for Devpost. Needs: pip install playwright && playwright install chromium"""
from pathlib import Path
from playwright.sync_api import sync_playwright
root = Path(__file__).resolve().parent.parent
out = root / "docs"; out.mkdir(exist_ok=True)
with sync_playwright() as p:
    page = p.chromium.launch().new_page(viewport={"width": 1500, "height": 1000})
    page.goto((root / "index.html").as_uri()); page.add_style_tag(content="body{zoom:1.25}")
    page.screenshot(path=out / "1-input.png")
    for i, name in ((0, "2-results"), (1, "3-requirements")):
        page.click(f"[data-s='{i}']"); page.click("#go"); page.wait_for_selector("#save:enabled", timeout=120000)
        page.screenshot(path=out / f"{name}.png")
