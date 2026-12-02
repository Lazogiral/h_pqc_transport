//! Aduana Blindada C-ABI (V14.0.0)
//! Valida punteros C no nulos, longitudes exactas, ausencia de solapamiento en memoria
//! y handles generacionales de 64 bits resistentes a Use-After-Wipe.

pub const MAX_HSM_SLOTS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerationSlotHandle {
    pub raw_handle: u64,
}

impl GenerationSlotHandle {
    pub fn encode(slot_index: u32, generation_token: u32) -> Result<Self, &'static str> {
        if slot_index >= MAX_HSM_SLOTS || generation_token == 0 {
            return Err("ERR_INVALID_SLOT_OR_GENERATION");
        }
        let raw_handle = ((slot_index as u64) << 32) | (generation_token as u64);
        Ok(Self { raw_handle })
    }

    pub fn decode_and_verify(self, expected_generations: &[u32; 4]) -> Result<usize, &'static str> {
        let slot_idx = (self.raw_handle >> 32) as usize;
        let token = (self.raw_handle & 0xFFFF_FFFF) as u32;
        if slot_idx >= MAX_HSM_SLOTS as usize || token == 0 {
            return Err("ERR_MALFORMED_C_ABI_HANDLE");
        }
        if expected_generations[slot_idx] != token {
            return Err("ERR_STALE_OR_WIPED_SLOT_HANDLE");
        }
        Ok(slot_idx)
    }
}

/// Verifica que dos regiones de memoria C no sean nulas, cumplan tamaño mínimo y NO se solapen
pub fn validate_disjoint_c_buffers(
    src_addr: usize,
    src_len: usize,
    dst_addr: usize,
    dst_len: usize,
    required_min_len: usize,
) -> Result<(), &'static str> {
    if src_addr == 0 || dst_addr == 0 {
        return Err("ERR_C_ABI_NULL_POINTER");
    }
    if src_len < required_min_len || dst_len < required_min_len {
        return Err("ERR_C_ABI_BUFFER_OVERFLOW_PREVENTED");
    }
    let src_end = src_addr.checked_add(src_len).ok_or("ERR_C_ABI_ADDR_WRAP")?;
    let dst_end = dst_addr.checked_add(dst_len).ok_or("ERR_C_ABI_ADDR_WRAP")?;

    let disjoint = src_end <= dst_addr || dst_end <= src_addr;
    if !disjoint {
        return Err("ERR_C_ABI_OVERLAPPING_POINTERS_REJECTED");
    }
    Ok(())
}
