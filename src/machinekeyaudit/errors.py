"""Errors that end a run with exit status 2."""

from __future__ import annotations


class InputError(Exception):
    """An input the tool cannot use: bad salt file, missing directory, output inside an input tree."""
