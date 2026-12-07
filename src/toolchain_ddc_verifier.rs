//! Verificacion Diverse Double-Compiling (DDC) contra Ataques "Trusting Trust" en Toolchain (V51.0.0)
//! Compara las huellas SHA-384 de dos compilaciones independientes y bloquea la ejecucion si difieren.

use ring::digest::{digest, SHA384};
use subtle::ConstantTimeEq;

pub fn verify_diverse_double_compiled_binaries(
    binary_toolchain_a: &[u8],
    binary_toolchain_b: &[u8],
) -> Result<[u8; 48], &'static str> {
    let hash_a = digest(&SHA384, binary_toolchain_a);
    let hash_b = digest(&SHA384, binary_toolchain_b);
    if hash_a.as_ref().ct_eq(hash_b.as_ref()).unwrap_u8() != 1 {
        return Err("ERR_TRUSTING_TRUST_TOOLCHAIN_BACKDOOR_DETECTED_EXECUTION_HALTED");
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(hash_a.as_ref());
    Ok(out)
}
