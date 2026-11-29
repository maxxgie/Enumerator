"""Dialog specifications used by the SPA for forms and confirmations."""


def confirm(title: str, message: str, action: str) -> dict:
    return {"type": "confirm", "title": title, "message": message, "action": action}


def form(title: str, fields: list[dict], action: str) -> dict:
    return {"type": "form", "title": title, "fields": fields, "action": action}