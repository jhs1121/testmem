from __future__ import annotations

import gzip
import json
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "vendor" / "telegram_tl" / "schema.json.gz"
VECTOR_ID = 0x1CB5C415


class TLParseError(ValueError):
    pass


@lru_cache(maxsize=1)
def load_schema() -> dict[str, Any]:
    if not SCHEMA_PATH.exists():
        return {"constructors": {}, "classes": {}, "constructor_names": {}}
    raw = gzip.decompress(SCHEMA_PATH.read_bytes())
    data = json.loads(raw)
    constructors: dict[int, Any] = {}
    constructor_names: dict[str, list[dict[str, Any]]] = {}
    for key, entry in (data.get("constructors") or {}).items():
        try:
            constructor_id = int(str(key), 16)
        except ValueError:
            continue
        versions = list(entry.get("versions") or [])
        versions.sort(key=lambda item: int(item.get("introduced_layer") or 0), reverse=True)
        constructors[constructor_id] = {"versions": versions}
        for version in versions:
            constructor_names.setdefault(str(version.get("name") or ""), []).append(version)
    return {"constructors": constructors, "classes": data.get("classes") or {}, "constructor_names": constructor_names}


class TLDecoder:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0
        schema = load_schema()
        self.constructors = schema["constructors"]
        self.constructor_names = schema["constructor_names"]

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def read(self, count: int) -> bytes:
        if count < 0 or self.offset + count > len(self.data):
            raise TLParseError("unexpected end of TL object")
        output = self.data[self.offset:self.offset + count]
        self.offset += count
        return output

    def read_u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def read_i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def read_i64(self) -> int:
        return struct.unpack("<q", self.read(8))[0]

    def read_f64(self) -> float:
        return struct.unpack("<d", self.read(8))[0]

    def read_tl_bytes(self) -> bytes:
        first = self.read(1)[0]
        if first < 254:
            length = first
            padding = (4 - ((length + 1) % 4)) % 4
        elif first == 254:
            extra = self.read(3)
            length = extra[0] | (extra[1] << 8) | (extra[2] << 16)
            padding = (4 - ((length + 4) % 4)) % 4
        else:
            raise TLParseError("invalid TL string length marker")
        value = self.read(length)
        self.read(padding)
        return value

    @staticmethod
    def primitive(type_name: str) -> bool:
        return type_name.lower() in {"int", "long", "double", "int128", "int256", "string", "bytes", "#"}

    @staticmethod
    def condition(parameter: dict[str, Any]) -> tuple[str, int] | None:
        value = str(parameter.get("condition") or "")
        if "." not in value:
            return None
        name, bit = value.split(".", 1)
        try:
            return name, int(bit)
        except ValueError:
            return None

    def parse_primitive(self, type_name: str) -> Any:
        lowered = type_name.lower()
        if lowered in {"int", "#", "bool"}:
            return self.read_i32()
        if lowered == "long":
            return self.read_i64()
        if lowered == "double":
            return self.read_f64()
        if lowered == "int128":
            return self.read(16).hex()
        if lowered == "int256":
            return self.read(32).hex()
        if lowered in {"string", "bytes"}:
            raw = self.read_tl_bytes()
            if lowered == "string":
                try:
                    return raw.decode("utf-8")
                except UnicodeDecodeError:
                    return raw.decode("utf-8", "backslashreplace")
            return raw.hex()
        raise TLParseError(f"unknown primitive {type_name}")

    def parse_constructor(self, constructor_id: int) -> dict[str, Any]:
        entry = self.constructors.get(constructor_id)
        if not entry:
            raise TLParseError(f"unknown constructor 0x{constructor_id:08x}")
        errors = []
        versions = entry.get("versions") or []
        for index, version in enumerate(versions):
            state = self.offset
            flags: dict[str, int] = {}
            output: dict[str, Any] = {"_": version.get("name", ""), "_id": f"0x{constructor_id:08x}"}
            if len(versions) > 1:
                output["_layer_used"] = version.get("introduced_layer")
            failed = ""
            for parameter in version.get("params") or []:
                condition = self.condition(parameter)
                if condition:
                    flag_name, bit = condition
                    if flag_name not in flags:
                        failed = f"missing flag {flag_name}"
                        break
                    if not flags[flag_name] & (1 << bit):
                        continue
                try:
                    value = self.parse_type(str(parameter.get("type") or ""), bool(parameter.get("is_bare")), flags)
                except Exception as exc:
                    failed = f"{parameter.get('name')}: {exc}"
                    break
                output[str(parameter.get("name") or "field")] = value
                if str(parameter.get("type") or "") == "#" or str(parameter.get("name") or "").startswith("flags"):
                    try:
                        flags[str(parameter.get("name") or "flags")] = int(value) & 0xFFFFFFFF
                    except Exception:
                        pass
            if not failed:
                return output
            errors.append(f"layer {version.get('introduced_layer')}: {failed}")
            self.offset = state
            if index == len(versions) - 1:
                raise TLParseError("; ".join(errors)[:500])
        raise TLParseError("constructor versions unavailable")

    def parse_bare_constructor(self, type_name: str, flags: dict[str, int]) -> dict[str, Any]:
        versions = self.constructor_names.get(type_name) or []
        if not versions:
            raise TLParseError(f"bare constructor {type_name} unavailable")
        errors=[]
        for version in versions:
            state=self.offset
            output={"_": type_name, "_bare": True}
            local_flags=dict(flags)
            failed=""
            for parameter in version.get("params") or []:
                condition=self.condition(parameter)
                if condition:
                    flag_name,bit=condition
                    if flag_name not in local_flags or not local_flags[flag_name] & (1<<bit):
                        continue
                try:value=self.parse_type(str(parameter.get("type") or ""),bool(parameter.get("is_bare")),local_flags)
                except Exception as exc:
                    failed=f"{parameter.get('name')}: {exc}";break
                output[str(parameter.get("name") or "field")]=value
                if str(parameter.get("type") or "") == "#" or str(parameter.get("name") or "").startswith("flags"):
                    try:local_flags[str(parameter.get("name") or "flags")]=int(value)&0xFFFFFFFF
                    except Exception:pass
            if not failed:return output
            errors.append(failed);self.offset=state
        raise TLParseError(";".join(errors)[:300])

    def parse_type(self, type_name: str, is_bare: bool, flags: dict[str, int]) -> Any:
        type_name = type_name.strip()
        if type_name == "true":
            return True
        if type_name.startswith(("Vector<", "vector<")) and type_name.endswith(">"):
            if type_name.startswith("Vector<"):
                vector_id = self.read_u32()
                if vector_id != VECTOR_ID:
                    raise TLParseError(f"bad vector id 0x{vector_id:08x}")
            inner = type_name[7:-1]
            count = self.read_i32()
            if count < 0 or count > 100000:
                raise TLParseError(f"unreasonable vector count {count}")
            output=[]
            for _ in range(count):
                output.append(self.parse_type(inner, self.primitive(inner), flags))
            return output
        if self.primitive(type_name):
            return self.parse_primitive(type_name)
        if type_name == "Bool" and not is_bare:
            constructor_id = self.read_u32()
            if constructor_id == 0x997275B5:
                return True
            if constructor_id == 0xBC799737:
                return False
            raise TLParseError(f"invalid Bool constructor 0x{constructor_id:08x}")
        if is_bare:
            return self.parse_bare_constructor(type_name, flags)
        constructor_id = self.read_u32()
        return self.parse_constructor(constructor_id)

    def parse_object(self) -> dict[str, Any]:
        constructor_id = self.read_u32()
        output = self.parse_constructor(constructor_id)
        output["_trailing_bytes"] = self.remaining()
        return output


def decode_tl_object(data: bytes, max_bytes: int = 64 * 1024) -> tuple[dict[str, Any] | None, str]:
    if len(data) < 4 or len(data) > max_bytes:
        return None, "outside automatic TL decode size bounds"
    try:
        return TLDecoder(data).parse_object(), ""
    except Exception as exc:
        return None, str(exc)[:300]


def truncate_decoded(value: Any, max_string: int = 700, depth: int = 0) -> Any:
    if depth > 8:
        return "…depth-limit…"
    if isinstance(value, dict):
        return {key: truncate_decoded(item, max_string, depth + 1) for key, item in list(value.items())[:80]}
    if isinstance(value, list):
        return [truncate_decoded(item, max_string, depth + 1) for item in value[:80]]
    if isinstance(value, str) and len(value) > max_string:
        return value[:max_string] + f"…truncated:{len(value)}"
    return value
