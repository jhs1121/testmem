# SPDX-License-Identifier: Apache-2.0
"""Small compatibility layer for the vendored crush-forensics ESE reader."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, NamedTuple


class DecodedValue(NamedTuple):
    text: str
    raw: bytes


@dataclass(frozen=True)
class ParseIssue:
    code: str
    params: dict[str, Any] = field(default_factory=dict, hash=False)
    detail: str | "ParseIssue" = ""

    def __str__(self) -> str:
        if self.detail:
            return f"{self.code}: {self.detail}"
        if self.params:
            return f"{self.code}: {self.params}"
        return self.code
