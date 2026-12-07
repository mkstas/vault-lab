from fastapi import Request

FLASH_SESSION_KEY = "_flash_messages"
ALLOWED_CATEGORIES = {"success", "info", "warning", "error"}


def flash(request: Request, message: str, category: str = "info") -> None:
    cat = category if category in ALLOWED_CATEGORIES else "info"
    session = getattr(request, "session", None)
    if session is None:
        return
    messages = list(session.get(FLASH_SESSION_KEY) or [])
    messages.append({"category": cat, "message": message})
    session[FLASH_SESSION_KEY] = messages


def pop_flashed_messages(request: Request) -> list[dict[str, str]]:
    session = getattr(request, "session", None)
    if session is None:
        return []
    raw = session.pop(FLASH_SESSION_KEY, None)
    if not isinstance(raw, list):
        return []
    result: list[dict[str, str]] = []
    for item in raw:
        if isinstance(item, dict) and "message" in item:
            result.append(
                {
                    "category": str(item.get("category") or "info"),
                    "message": str(item["message"]),
                }
            )
    return result
