use crate::obfuscator::OBFUSCATED_INNER_MTU;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;

pub const MESH_MAGIC: u8 = 0x50;
pub const MAX_MESH_TTL: u8 = 8;
pub const MESH_HEADER_LEN: usize = 1 + 1 + 16 + 48; // 66 bytes
pub const MESH_MAX_PAYLOAD: usize = OBFUSCATED_INNER_MTU - MESH_HEADER_LEN; // 926 bytes
const SEEN_CACHE_CAP: usize = 2048;

pub enum MeshAction {
    DeliverLocal(Vec<u8>),
    ForwardTo { next_hop: SocketAddr, cell_992: [u8; OBFUSCATED_INNER_MTU] },
    Drop,
}

pub struct TacticalMeshRouter {
    local_node_id: [u8; 48],
    routes: HashMap<[u8; 48], SocketAddr>,
    default_relay: Option<SocketAddr>,
    seen_set: HashSet<[u8; 16]>,
    seen_order: VecDeque<[u8; 16]>,
}

impl TacticalMeshRouter {
    pub fn new(local_node_id: [u8; 48]) -> Self {
        Self {
            local_node_id,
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

    pub fn wrap_for_mesh(
        packet_id: [u8; 16],
        dest_node_id: [u8; 48],
        e2e_payload: &[u8],
    ) -> Result<[u8; OBFUSCATED_INNER_MTU], &'static str> {
        if e2e_payload.len() > MESH_MAX_PAYLOAD {
            return Err("ERR_MESH_PAYLOAD_TOO_LARGE");
        }
        let mut cell = [0u8; OBFUSCATED_INNER_MTU];
        cell[0] = MESH_MAGIC;
        cell[1] = MAX_MESH_TTL;
        cell[2..18].copy_from_slice(&packet_id);
        cell[18..66].copy_from_slice(&dest_node_id);
        cell[66..66 + e2e_payload.len()].copy_from_slice(e2e_payload);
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
        if !self.record_packet_id(pkt_id) {
            return MeshAction::Drop; // Bloqueo anti-bucle y anti-duplicado
        }

        let mut dest_id = [0u8; 48];
        dest_id.copy_from_slice(&cell_992[18..66]);

        if dest_id == self.local_node_id {
            return MeshAction::DeliverLocal(cell_992[66..].to_vec());
        }

        if ttl <= 1 {
            return MeshAction::Drop;
        }

        let next_hop = self.routes.get(&dest_id).copied().or(self.default_relay);
        let Some(hop_addr) = next_hop else {
            return MeshAction::Drop;
        };

        let mut fwd_cell = *cell_992;
        fwd_cell[1] = ttl - 1;
        MeshAction::ForwardTo {
            next_hop: hop_addr,
            cell_992: fwd_cell,
        }
    }
}
