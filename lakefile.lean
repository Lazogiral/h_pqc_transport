import Lake
open Lake DSL

package «hpqc_nexus_formal» where
  version := v!"98.0.0"

@[default_target]
lean_lib «HpqcNexusSpec» where
  srcDir := "lean_proofs"
