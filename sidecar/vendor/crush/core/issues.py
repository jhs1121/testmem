# Minimal MacDFIR vendor stub for the Apache-2.0 crush-forensics Realm parser.
from dataclasses import dataclass, field
from typing import Any

@dataclass
class ParseIssue:
    code: str
    params: dict[str, Any] = field(default_factory=dict)
    detail: str = ""
    def __str__(self) -> str:
        suffix = f" ({self.detail})" if self.detail else ""
        return f"{self.code}{suffix}"
