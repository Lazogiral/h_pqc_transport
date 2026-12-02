import Lake
open Lake DSL

package hpqc_nexus_spec where
  version := v!"10.0.0"

@[default_target]
lean_lib HpqcNexusSpec where
  srcDir := "lean_proofs"
