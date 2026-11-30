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
lattice_suites = ("ED-ML-44", "ED-FN-512", "SR-ML-44", "SR-FN-512")
print("static const struct lattice_vector lattice_vectors[] = {")
for code, name in enumerate(lattice_suites, 1):
    filename = f"h{code}.json"
    v1 = json.loads((directory / filename).read_text())
    v2 = json.loads((directory / "v2" / filename).read_text())
    if v1["suite"] != name or v2["suite"] != name or v2["signature_version"] != "v2":
        raise ValueError(f"unexpected suite or signature version in {filename}")
    print(f"{{ .suite = {code},")
    for field in ("master_seed", "msg", "ctx", "nonce", "public_key"):
        print(f"  .{field} = {byte_span(v2[field + '_hex'])},")
    print(f"  .v1_signature = {byte_span(v1['signature_hex'])},")
    print(f"  .v2_signature = {byte_span(v2['signature_hex'])} }},")
print("};")


def emit_vrf_vector(path, code, suite, profile=None):
    vector = json.loads(path.read_text())
    if (vector["suite"] != suite or vector["vrf_version"] != "v2"
            or vector.get("profile_name") != profile):
        raise ValueError(f"unexpected suite, VRF version or profile in {path}")
    profile_literal = "NULL" if profile is None else json.dumps(profile)
    print(f"{{ .suite = {code}, .profile = {profile_literal},")
    for field in ("master_seed", "public_key", "input", "proof", "output_context", "output"):
        print(f"  .{field} = {byte_span(vector[field + '_hex'])},")
    print("},")


vrf_dir = directory / "vrf" / "v2"
print("static const struct vrf_vector vrf_vectors[] = {")
for code, suite in enumerate(lattice_suites, 1):
    emit_vrf_vector(vrf_dir / f"h{code}.json", code, suite)
for profile_dir in sorted(vrf_dir.glob("shrincs-*")):
    for code, suite in enumerate(("ED-SH", "SR-SH"), 5):
        emit_vrf_vector(profile_dir / f"h{code}.json", code, suite, profile_dir.name)
print("};")
