"""Table specification helpers."""


def table(rows: list[dict], columns: list[dict], name: str = "table") -> dict:
    return {"type": "table", "name": name, "columns": columns, "rows": rows}


def column(key: str, label: str, kind: str = "text") -> dict:
    return {"key": key, "label": label, "kind": kind}