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


def emit_vrf_vector(path, code, suite, profile=None):
    vector = json.loads(path.read_text())
    if vector["suite"] != suite or vector.get("profile_name") != profile:
        raise ValueError(f"unexpected suite or profile in {path}")
    profile_literal = "NULL" if profile is None else json.dumps(profile)
    print(f"{{ .suite = {code}, .profile = {profile_literal},")
    for field in ("root_seed", "public_key", "input", "proof", "output_context", "output"):
        print(f"  .{field} = {byte_span(vector[field + '_hex'])},")
    print("},")


# One fixed-length suite, one delta-length suite, and the ED-SH dedicated
# key of every profile. The C test runs the row of the profile it was built
# with. The Rust tests pin every vector.
vrf_dir = directory / "vrf"
print("static const struct vrf_vector vrf_vectors[] = {")
for code, suite in ((1, "ED-ML-44"), (4, "SR-FN-512")):
    emit_vrf_vector(vrf_dir / f"h{code}.json", code, suite)
for profile_dir in sorted(vrf_dir.glob("shrincs-*")):
    emit_vrf_vector(profile_dir / "h5.json", 5, "ED-SH", profile_dir.name)
print("};")
