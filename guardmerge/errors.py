"""Error types for guardmerge."""

from __future__ import annotations

from typing import Any, Dict


class GuardmergeError(Exception):
    """Base class for errors with a stable machine-readable code."""

    code = "guardmerge_error"

    def __init__(self, message: str, *, path: str | None = None, details: Dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        self.path = path
        self.details = details or {}

    def to_json(self) -> Dict[str, Any]:
        error: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.path is not None:
            error["path"] = self.path
        if self.details:
            error["details"] = self.details
        return error


class InputError(GuardmergeError):
    """The request JSON is syntactically valid but semantically invalid."""

    code = "input_error"


class InternalAnalysisError(GuardmergeError):
    code = "internal_error"
