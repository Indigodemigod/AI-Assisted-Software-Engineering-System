"""Domain errors raised by the service layer.

The API layer translates these into HTTP responses; services never import FastAPI.
"""

from __future__ import annotations


class InvalidQueryError(ValueError):
    """The caller supplied an invalid filter, cursor or time range."""


class InvalidRequestError(ValueError):
    """A request is well-formed but not allowed (bad field name, reserved event type, ...)."""


class NotFoundError(LookupError):
    """The referenced record does not exist."""
