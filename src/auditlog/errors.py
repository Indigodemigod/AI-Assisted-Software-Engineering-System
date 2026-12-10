"""Domain errors raised by the service layer.

The API layer translates these into HTTP responses; services never import FastAPI.
"""

from __future__ import annotations


class InvalidQueryError(ValueError):
    """The caller supplied an invalid filter, cursor or time range."""
