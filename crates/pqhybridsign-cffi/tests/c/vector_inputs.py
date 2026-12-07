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
# One delta-suite vector: the Rust tests pin all four vectors.
for code, name in ((2, "ED-FN-512"),):
    filename = f"h{code}.json"
    vector = json.loads((directory / filename).read_text())
    if vector["suite"] != name:
        raise ValueError(f"unexpected suite in {filename}")
    print(f"{{ .suite = {code},")
    for field in ("root_seed", "msg", "ctx", "nonce", "public_key"):
        print(f"  .{field} = {byte_span(vector[field + '_hex'])},")
    print(f"  .signature = {byte_span(vector['signature_hex'])} }},")
