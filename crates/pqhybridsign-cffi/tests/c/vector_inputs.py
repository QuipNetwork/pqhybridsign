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
print("static const struct lattice_vector lattice_vectors[] = {")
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
print("};")


# The ED-SH VRF vector of every SHRINCS profile. The C test runs the row of
# the profile it was built with, which this script cannot know. The Python
# and npm tests each carry one lattice vector, and the Rust tests pin every
# vector.
print("static const struct vrf_vector vrf_vectors[] = {")
for profile_dir in sorted((directory / "vrf").glob("shrincs-*")):
    path = profile_dir / "h5.json"
    vector = json.loads(path.read_text())
    if vector["suite"] != "ED-SH" or vector["profile_name"] != profile_dir.name:
        raise ValueError(f"unexpected suite or profile in {path}")
    print(f"{{ .suite = 5, .profile = {json.dumps(profile_dir.name)},")
    for field in ("root_seed", "public_key", "input", "proof", "output_context", "output"):
        print(f"  .{field} = {byte_span(vector[field + '_hex'])},")
    print("},")
print("};")
