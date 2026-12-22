//! Enrutador Tactico de Malla Blindado (HPQC-NEXUS V100.0.0)
//! - Cero llaves simetricas hardcodeadas: `new()` genera entropia fresca CSPRNG por instancia,
//!   y `new_with_mesh_key()` / `wrap_for_mesh_authenticated()` exigen clave derivada de sesion.

use crate::obfuscator::OBFUSCATED_INNER_MTU;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MESH_MAGIC: u8 = 0x50;
pub const MAX_MESH_TTL: u8 = 8;
pub const MESH_HEADER_LEN: usize = 82;
pub const MESH_MAX_PAYLOAD: usize = OBFUSCATED_INNER_MTU - MESH_HEADER_LEN;
const SEEN_CACHE_CAP: usize = 2048;

pub enum MeshAction {
    DeliverLocal(Vec<u8>),
    ForwardTo { next_hop: SocketAddr, cell_992: [u8; OBFUSCATED_INNER_MTU] },
    Drop,
}

pub struct TacticalMeshRouter {
    local_node_id: [u8; 48],
    mesh_auth_key: Zeroizing<[u8; 32]>,
    routes: HashMap<[u8; 48], SocketAddr>,
    default_relay: Option<SocketAddr>,
    seen_set: HashSet<[u8; 16]>,
    seen_order: VecDeque<[u8; 16]>,
}

impl TacticalMeshRouter {
    /// Inicializa un enrutador aislado con una clave CSPRNG fresca unica de 256 bits
    pub fn new(local_node_id: [u8; 48]) -> Self {
        let mut ephemeral_key = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut ephemeral_key);
        Self::new_with_mesh_key(local_node_id, ephemeral_key)
    }

    pub fn new_with_mesh_key(local_node_id: [u8; 48], mesh_auth_key: [u8; 32]) -> Self {
        Self {
            local_node_id,
            mesh_auth_key: Zeroizing::new(mesh_auth_key),
            routes: HashMap::new(),
            default_relay: None,
            seen_set: HashSet::with_capacity(SEEN_CACHE_CAP),
            seen_order: VecDeque::with_capacity(SEEN_CACHE_CAP),
        }
    }

    pub fn add_route(&mut self, dest_node_id: [u8; 48], next_hop: SocketAddr) {
        self.routes.insert(dest_node_id, next_hop);
    }

    pub fn set_default_relay(&mut self, relay_addr: SocketAddr) {
        self.default_relay = Some(relay_addr);
    }

    fn compute_hop_mac(key_bytes: &[u8; 32], magic: u8, ttl: u8, pkt_id: &[u8; 16], dest_id: &[u8; 48]) -> [u8; 16] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, key_bytes);
        let mut msg = Vec::with_capacity(66);
        msg.push(magic);
        msg.push(ttl);
        msg.extend_from_slice(pkt_id);
        msg.extend_from_slice(dest_id);
        let tag = hmac::sign(&key, &msg);
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    }

    /// Encapsula una celda usando la clave autenticada de este enrutador
    pub fn wrap_outgoing_cell(
        &self,
        packet_id: [u8; 16],
        dest_node_id: [u8; 48],
        e2e_payload: &[u8],
    ) -> Result<[u8; OBFUSCATED_INNER_MTU], &'static str> {
        Self::wrap_for_mesh_authenticated(&self.mesh_auth_key, packet_id, dest_node_id, e2e_payload)
    }

    /// Encapsula una celda con entropia CSPRNG efimera (sin llaves estaticas globales)
    pub fn wrap_for_mesh(
        packet_id: [u8; 16],
        dest_node_id: [u8; 48],
        e2e_payload: &[u8],
    ) -> Result<[u8; OBFUSCATED_INNER_MTU], &'static str> {
        let mut rand_key = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *rand_key)
            .map_err(|_| "ERR_MESH_WRAP_RNG")?;
        Self::wrap_for_mesh_authenticated(&rand_key, packet_id, dest_node_id, e2e_payload)
    }

    pub fn wrap_for_mesh_authenticated(
        mesh_auth_key: &[u8; 32],
        packet_id: [u8; 16],
        dest_node_id: [u8; 48],
        e2e_payload: &[u8],
    ) -> Result<[u8; OBFUSCATED_INNER_MTU], &'static str> {
        if mesh_auth_key.iter().all(|&b| b == 0) {
            return Err("ERR_MESH_ZERO_AUTH_KEY_FORBIDDEN");
        }
        if e2e_payload.len() > MESH_MAX_PAYLOAD {
            return Err("ERR_MESH_PAYLOAD_TOO_LARGE");
        }
        let mut cell = [0u8; OBFUSCATED_INNER_MTU];
        cell[0] = MESH_MAGIC;
        cell[1] = MAX_MESH_TTL;
        cell[2..18].copy_from_slice(&packet_id);
        cell[18..66].copy_from_slice(&dest_node_id);
        let mac = Self::compute_hop_mac(mesh_auth_key, MESH_MAGIC, MAX_MESH_TTL, &packet_id, &dest_node_id);
        cell[66..82].copy_from_slice(&mac);
        cell[82..82 + e2e_payload.len()].copy_from_slice(e2e_payload);
        Ok(cell)
    }

    fn record_packet_id(&mut self, pkt_id: [u8; 16]) -> bool {
        if self.seen_set.contains(&pkt_id) {
            return false;
        }
        if self.seen_order.len() >= SEEN_CACHE_CAP {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_set.remove(&oldest);
            }
        }
        self.seen_set.insert(pkt_id);
        self.seen_order.push_back(pkt_id);
        true
    }

    pub fn process_incoming_cell(&mut self, cell_992: &[u8; OBFUSCATED_INNER_MTU]) -> MeshAction {
        if cell_992[0] != MESH_MAGIC {
            return MeshAction::Drop;
        }
        let ttl = cell_992[1];
        if ttl == 0 || ttl > MAX_MESH_TTL {
            return MeshAction::Drop;
        }
        let mut pkt_id = [0u8; 16];
        pkt_id.copy_from_slice(&cell_992[2..18]);
        let mut dest_id = [0u8; 48];
        dest_id.copy_from_slice(&cell_992[18..66]);
        let recv_mac = &cell_992[66..82];

        let expected_mac = Self::compute_hop_mac(&self.mesh_auth_key, MESH_MAGIC, ttl, &pkt_id, &dest_id);
        if recv_mac.ct_eq(&expected_mac).unwrap_u8() != 1 {
            return MeshAction::Drop;
        }

        if !self.record_packet_id(pkt_id) {
            return MeshAction::Drop;
        }

        if dest_id == self.local_node_id {
            return MeshAction::DeliverLocal(cell_992[82..].to_vec());
        }

        if ttl <= 1 {
            return MeshAction::Drop;
        }

        let next_hop = self.routes.get(&dest_id).copied().or(self.default_relay);
        let Some(hop_addr) = next_hop else {
            return MeshAction::Drop;
        };

        let next_ttl = ttl - 1;
        let next_mac = Self::compute_hop_mac(&self.mesh_auth_key, MESH_MAGIC, next_ttl, &pkt_id, &dest_id);
        let mut fwd_cell = *cell_992;
        fwd_cell[1] = next_ttl;
        fwd_cell[66..82].copy_from_slice(&next_mac);
        MeshAction::ForwardTo {
            next_hop: hop_addr,
            cell_992: fwd_cell,
        }
    }
}
