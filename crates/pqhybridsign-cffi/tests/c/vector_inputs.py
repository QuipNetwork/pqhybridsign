# SPDX-License-Identifier: AGPL-3.0-or-later
"""Render the shared JSON fixtures as byte spans for the native C test."""
import json
from pathlib import Path
import sys


def byte_span(hex_string):
    data = bytes.fromhex(hex_string)
    values = ", ".join(f"0x{byte:02x}" for byte in data)
    return f"{{ (const uint8_t[]){{ {values or '0'} }}, {len(data)} }}"


directory = Path(sys.argv[1])
# One delta-suite vector: check_ed_ml44 in main.c already covers the
# fixed-length v2 path, and the Rust tests pin all four vectors.
for code, name in ((2, "ED-FN-512"),):
    filename = f"h{code}.json"
    v1 = json.loads((directory / filename).read_text())
    v2 = json.loads((directory / "v2" / filename).read_text())
    if v1["suite"] != name or v2["suite"] != name or v2["signature_version"] != "v2":
        raise ValueError(f"unexpected suite or signature version in {filename}")
    print(f"{{ .suite = {code},")
    for field in ("root_seed", "msg", "ctx", "nonce", "public_key"):
        print(f"  .{field} = {byte_span(v2[field + '_hex'])},")
    print(f"  .v1_signature = {byte_span(v1['signature_hex'])},")
    print(f"  .v2_signature = {byte_span(v2['signature_hex'])} }},")
