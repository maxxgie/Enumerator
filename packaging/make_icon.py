"""Generate the Enumerator application icon (packaging/enumerator.ico).

Design: a bold cyan "E" whose three arms end in enumeration dots (the
list/enumerate motif), on a deep-navy rounded tile. Rendered at 2048px
with Pillow and downscaled to the standard ICO sizes so small sizes stay
legible. Re-run after design tweaks::

    python packaging/make_icon.py

Writes ``packaging/enumerator.ico`` and a ``packaging/enumerator.png``
preview. No external assets required.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
ICO_PATH = HERE / "enumerator.ico"
PNG_PATH = HERE / "enumerator.png"

S = 2048  # supersampled master size


def _gradient_tile(size: int) -> Image.Image:
    """Vertical navy gradient clipped to a rounded square."""
    top = (13, 27, 46)  # #0D1B2E
    bottom = (23, 52, 84)  # #173454
    grad = Image.new("RGB", (1, size))
    for y in range(size):
        t = y / max(size - 1, 1)
        grad.putpixel(
            (0, y),
            tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(3)),
        )
    grad = grad.resize((size, size))

    mask = Image.new("L", (size, size), 0)
    radius = size * 190 // 1024
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, size - 1, size - 1], radius=radius, fill=255
    )
    tile = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    tile.paste(grad, (0, 0), mask)
    return tile


def render(size: int = S) -> Image.Image:
    k = size / 1024.0  # 1024-space coordinates -> render space

    def box(x0: float, y0: float, x1: float, y1: float) -> list[int]:
        return [round(x0 * k), round(y0 * k), round(x1 * k), round(y1 * k)]

    img = _gradient_tile(size)
    draw = ImageDraw.Draw(img)

    cyan = (56, 189, 248, 255)  # #38BDF8
    white = (248, 250, 252, 255)  # #F8FAFC
    bar_r = round(26 * k)

    # E spine + arms (arms stop short of the dots).
    draw.rounded_rectangle(box(288, 236, 416, 788), radius=bar_r, fill=cyan)
    draw.rounded_rectangle(box(288, 236, 672, 356), radius=bar_r, fill=cyan)
    draw.rounded_rectangle(box(288, 456, 616, 560), radius=bar_r, fill=cyan)
    draw.rounded_rectangle(box(288, 668, 672, 788), radius=bar_r, fill=cyan)

    # Enumeration dots at each arm tip.
    for cx, cy, r in ((768, 296, 78), (704, 508, 66), (768, 728, 78)):
        draw.ellipse(
            box(cx - r, cy - r, cx + r, cy + r), fill=white
        )

    return img


def main() -> None:
    master = render(S)
    sizes = [(16, 16), (20, 20), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    master.save(ICO_PATH, format="ICO", sizes=sizes)
    preview = master.resize((512, 512), Image.LANCZOS)
    preview.save(PNG_PATH, format="PNG")
    print(f"wrote {ICO_PATH} ({ICO_PATH.stat().st_size} bytes)")
    print(f"wrote {PNG_PATH} ({PNG_PATH.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
