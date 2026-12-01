//! Guardián Anti-DoS de Fragmentación UDP (Debilidad #1: Cuotas por IP, Límite Global y TTL estricto).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_PENDING_PER_IP: usize = 2;
pub const MAX_GLOBAL_PENDING: usize = 256;
pub const MAX_ALLOWED_FRAGMENTS: u16 = 16;
pub const FRAGMENT_ASSEMBLY_TTL: Duration = Duration::from_millis(2_000);

struct PendingAssembly {
    src_ip: IpAddr,
    created_at: Instant,
    total_frags: u16,
    chunks: BTreeMap<u16, Zeroizing<Vec<u8>>>,
}

pub struct BoundedFragmentReassembler {
    assemblies: HashMap<u64, PendingAssembly>,
}

impl BoundedFragmentReassembler {
    pub fn new() -> Self {
        Self {
            assemblies: HashMap::new(),
        }
    }

    /// Purga ensamblajes expirados (> 2000 ms) para liberar RAM automáticamente
    pub fn purge_expired(&mut self) {
        let now = Instant::now();
        self.assemblies
            .retain(|_, entry| now.duration_since(entry.created_at) <= FRAGMENT_ASSEMBLY_TTL);
    }

    pub fn active_count(&self) -> usize {
        self.assemblies.len()
    }

    /// Inserta un fragmento validando cuota por IP, límite global y total de fragmentos
    pub fn ingest_fragment(
        &mut self,
        src_ip: IpAddr,
        msg_id: u64,
        frag_idx: u16,
        total_frags: u16,
        payload: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, &'static str> {
        if total_frags == 0 || total_frags > MAX_ALLOWED_FRAGMENTS || frag_idx >= total_frags {
            return Err("ERR_INVALID_FRAGMENT_BOUNDS");
        }

        self.purge_expired();

        if !self.assemblies.contains_key(&msg_id) {
            if self.assemblies.len() >= MAX_GLOBAL_PENDING {
                return Err("ERR_GLOBAL_FRAGMENT_QUOTA_EXCEEDED");
            }
            let ip_count = self.assemblies.values().filter(|a| a.src_ip == src_ip).count();
            if ip_count >= MAX_PENDING_PER_IP {
                return Err("ERR_PER_IP_FRAGMENT_QUOTA_EXCEEDED");
            }
            self.assemblies.insert(
                msg_id,
                PendingAssembly {
                    src_ip,
                    created_at: Instant::now(),
                    total_frags,
                    chunks: BTreeMap::new(),
                },
            );
        }

        let entry = self.assemblies.get_mut(&msg_id).ok_or("ERR_ASSEMBLY_MISSING")?;
        if entry.src_ip != src_ip || entry.total_frags != total_frags {
            return Err("ERR_FRAGMENT_CONTEXT_MISMATCH");
        }

        entry.chunks.insert(frag_idx, Zeroizing::new(payload.to_vec()));

        if entry.chunks.len() == (total_frags as usize) {
            let completed = self.assemblies.remove(&msg_id).ok_or("ERR_ASSEMBLY_VANISHED")?;
            let mut full_msg = Zeroizing::new(Vec::new());
            for idx in 0..total_frags {
                let part = completed.chunks.get(&idx).ok_or("ERR_FRAGMENT_GAP")?;
                full_msg.extend_from_slice(part);
            }
            return Ok(Some(full_msg));
        }

        Ok(None)
    }
}
