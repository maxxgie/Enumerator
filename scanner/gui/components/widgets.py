"""Generic widget helpers."""


def widget(title: str, body, kind: str = "panel") -> dict:
    return {"type": kind, "title": title, "body": body}