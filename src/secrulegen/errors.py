"""Errors raised by the public API."""

from __future__ import annotations


class SecrulegenError(Exception):
    """Base class. `hint` says what to change to fix the error."""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


class UsageError(SecrulegenError):
    """A wrong option, path or name given by the caller (CLI exit code 64)."""


class ModelPreflightError(SecrulegenError):
    """The configured model cannot be reached or does not accept tool calls."""
