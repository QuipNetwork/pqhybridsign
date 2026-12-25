-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto
import PQHybridSign.Core.Message
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Component
import PQHybridSign.Core.Composite
import PQHybridSign.Core.Derive
import PQHybridSign.Core.Stateful
import PQHybridSign.Core.Vrf
import PQHybridSign.Core.Zeroize
import PQHybridSign.Bindings.Abi
import PQHybridSign.Templates.ClassicalScheme
import PQHybridSign.Templates.PqScheme
import PQHybridSign.Templates.StatefulPqScheme
import PQHybridSign.Templates.HybridSuite
import PQHybridSign.Templates.ExampleInstantiation
import PQHybridSign.Audit.Requirements

/-!
# PQHybridSign Formal Specification (Lean 4)

Root module re-exporting the complete formal specification, security proofs,
compile-enforced algorithm integration templates, cross-language ABI contracts,
and audit traceability matrix for the `pqhybridsign` workspace.
-/
