use crate::handshake::{HybridNodeIdentity, HybridSignature};
use ring::digest::{digest, SHA384};
use std::fs;
use std::path::Path;

pub fn sha384_file(path: &Path) -> Result<[u8; 48], &'static str> {
    let bytes = fs::read(path).map_err(|_| "ERR_ATTESTATION_FILE_READ")?;
    let d = digest(&SHA384, &bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}

pub struct BuildAttestationManifest {
    pub binary_sha384: [u8; 48],
    pub lockfile_sha384: [u8; 48],
    pub formal_spec_sha384: [u8; 48],
    pub authority_sig: HybridSignature,
}

impl BuildAttestationManifest {
    fn canonical_payload(bin_h: &[u8; 48], lock_h: &[u8; 48], spec_h: &[u8; 48]) -> Vec<u8> {
        let mut v = Vec::with_capacity(160);
        v.extend_from_slice(b"HPQC-ATTEST-V6.1");
        v.extend_from_slice(bin_h);
        v.extend_from_slice(lock_h);
        v.extend_from_slice(spec_h);
        v
    }
    pub fn sign_current_build(authority: &HybridNodeIdentity, lock_path: &Path, spec_path: &Path) -> Result<Self, &'static str> {
        let exe = std::env::current_exe().map_err(|_| "ERR_CURRENT_EXE")?;
        let binary_sha384 = sha384_file(&exe)?;
        let lockfile_sha384 = sha384_file(lock_path)?;
        let formal_spec_sha384 = sha384_file(spec_path)?;
        let msg = Self::canonical_payload(&binary_sha384, &lockfile_sha384, &formal_spec_sha384);
        let authority_sig = authority.sign_transcript(&msg);
        Ok(Self { binary_sha384, lockfile_sha384, formal_spec_sha384, authority_sig })
    }
    pub fn verify_runtime_integrity(&self, auth_ed: &[u8], auth_pq: &[u8], lock_path: &Path, spec_path: &Path) -> Result<(), &'static str> {
        let exe = std::env::current_exe().map_err(|_| "ERR_CURRENT_EXE")?;
        if sha384_file(&exe)? != self.binary_sha384 { return Err("ERR_BINARY_HASH_MISMATCH"); }
        if sha384_file(lock_path)? != self.lockfile_sha384 { return Err("ERR_LOCKFILE_HASH_MISMATCH"); }
        if sha384_file(spec_path)? != self.formal_spec_sha384 { return Err("ERR_FORMAL_SPEC_HASH_MISMATCH"); }
        let msg = Self::canonical_payload(&self.binary_sha384, &self.lockfile_sha384, &self.formal_spec_sha384);
        if !HybridNodeIdentity::verify_transcript(auth_ed, auth_pq, &msg, &self.authority_sig) {
            return Err("ERR_ATTESTATION_SIGNATURE_INVALID");
        }
        Ok(())
    }
}
