# Minimal MacDFIR vendor stub; Realm logical extraction uses bytes-only APIs.
from dataclasses import dataclass, field
from typing import Any

@dataclass
class ParseResult:
    viewer_type: str
    data: Any
    sub_nodes: list[Any] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    text_index: str = ""

class AbstractParser:
    def _ext_match(self, path: str) -> bool:
        return any(path.lower().endswith(ext) for ext in getattr(self, "SUPPORTED_EXTENSIONS", []))
