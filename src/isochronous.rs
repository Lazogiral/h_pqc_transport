use crate::shield::AeadEngine;
use crate::transport::{CovertTransport, WIRE_MTU};
use std::collections::VecDeque;

pub struct IsochronousCellScheduler {
    real_queue: VecDeque<[u8; WIRE_MTU]>,
    pub real_cells_sent: u64,
    pub chaff_cells_sent: u64,
}

impl IsochronousCellScheduler {
    pub fn new() -> Self {
        Self { real_queue: VecDeque::new(), real_cells_sent: 0, chaff_cells_sent: 0 }
    }
    pub fn enqueue_real_cells(&mut self, cells: Vec<[u8; WIRE_MTU]>) {
        for c in cells { self.real_queue.push_back(c); }
    }
    pub fn next_isochronous_tick(&mut self, engine: &mut AeadEngine) -> Result<[u8; WIRE_MTU], &'static str> {
        if let Some(real_cell) = self.real_queue.pop_front() {
            self.real_cells_sent += 1;
            Ok(real_cell)
        } else {
            let chaff = CovertTransport::generate_chaff_packet(engine)?;
            self.chaff_cells_sent += 1;
            Ok(chaff)
        }
    }
}
