"""Fake ``binaryninja.log``: records every message in ``messages``."""

from __future__ import annotations

from typing import Any

messages: list[tuple[str, str, str]] = []
"""``(level, logger_name, text)`` for every message logged."""


def _record(level: str, text: Any, logger: str = "") -> None:
    str(text).encode("utf-8")  # the real log functions pass the text to the core as strict UTF-8
    messages.append((level, logger, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _record("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _record("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _record("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _record("error", text, logger)


def log_alert(text: Any, logger: str = "") -> None:
    _record("alert", text, logger)


class Logger:
    """Mirror of ``binaryninja.log.Logger(session_id, logger_name)``."""

    created: list[tuple[int, str]] = []

    def __init__(self, session_id: int, logger_name: str, handle: Any = None) -> None:
        self.session_id = session_id
        self.logger_name = logger_name
        Logger.created.append((session_id, logger_name))

    def log_debug(self, message: str) -> None:
        _record("debug", message, self.logger_name)

    def log_info(self, message: str) -> None:
        _record("info", message, self.logger_name)

    def log_warn(self, message: str) -> None:
        _record("warn", message, self.logger_name)

    def log_error(self, message: str) -> None:
        _record("error", message, self.logger_name)

    def log_alert(self, message: str) -> None:
        _record("alert", message, self.logger_name)


def reset() -> None:
    messages.clear()
    Logger.created.clear()


def find(level: str | None = None, contains: str = "") -> list[str]:
    """Messages (text only) filtered by level and substring."""
    return [text for lvl, _, text in messages if (level is None or lvl == level) and contains in text]
