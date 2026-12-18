Realm logical parsing code in this directory is vendored unmodified from
`kalink0/crush-forensics` (Apache License 2.0), primarily
`crush/parsers/realm_parser.py` and `crush/core/byte_strings.py`.
Minimal `vfs`, `issues`, and parser-base compatibility modules are MacDFIR
stubs used only so the byte-oriented parser can run inside the sidecar.
