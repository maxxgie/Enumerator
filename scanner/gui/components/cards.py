"""Card and KPI helpers."""


def cards(items: list[dict]) -> dict:
    return {"type": "cards", "items": items}


def card(label: str, value, hint: str = "") -> dict:
    return {"label": label, "value": value, "hint": hint}