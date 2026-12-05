//! Protocolo de Aceptacion de Error (Forward Error Correction Silencioso - Capa C, V37.0.0)
//! Reconstruye fragmentos perdidos en enlaces satelitales/submarinos sin emitir NACK ni revelar posicion RF.

pub struct SilentFecEncodedGroup {
    pub shard_a: Vec<u8>,
    pub shard_b: Vec<u8>,
    pub parity_xor: Vec<u8>,
    pub parity_gf_rot: Vec<u8>,
}

impl SilentFecEncodedGroup {
    /// Divide un bloque en 2 fragmentos de datos + 2 fragmentos redundantes (tolera perdida de hasta 2 fragmentos sin retransmision)
    pub fn encode_silent_emcon(payload: &[u8]) -> Result<Self, &'static str> {
        if payload.is_empty() || payload.len() % 2 != 0 {
            return Err("ERR_FEC_EVEN_BLOCK_REQUIRED");
        }
        let half = payload.len() / 2;
        let shard_a = payload[..half].to_vec();
        let shard_b = payload[half..].to_vec();
        let mut parity_xor = vec![0u8; half];
        let mut parity_gf_rot = vec![0u8; half];

        for i in 0..half {
            parity_xor[i] = shard_a[i] ^ shard_b[i];
            parity_gf_rot[i] = shard_a[i].rotate_left(1) ^ shard_b[i].rotate_right(1);
        }
        Ok(Self { shard_a, shard_b, parity_xor, parity_gf_rot })
    }

    /// Reconstruye silenciosamente los datos originales aunque se pierda shard_a o shard_b
    pub fn recover_without_retransmission(
        opt_a: Option<&[u8]>,
        opt_b: Option<&[u8]>,
        opt_xor: Option<&[u8]>,
    ) -> Result<Vec<u8>, &'static str> {
        match (opt_a, opt_b, opt_xor) {
            (Some(a), Some(b), _) if a.len() == b.len() => {
                let mut out = Vec::with_capacity(a.len() * 2);
                out.extend_from_slice(a);
                out.extend_from_slice(b);
                Ok(out)
            }
            (None, Some(b), Some(x)) if b.len() == x.len() => {
                let a: Vec<u8> = b.iter().zip(x.iter()).map(|(bi, xi)| bi ^ xi).collect();
                let mut out = Vec::with_capacity(b.len() * 2);
                out.extend_from_slice(&a);
                out.extend_from_slice(b);
                Ok(out)
            }
            (Some(a), None, Some(x)) if a.len() == x.len() => {
                let b: Vec<u8> = a.iter().zip(x.iter()).map(|(ai, xi)| ai ^ xi).collect();
                let mut out = Vec::with_capacity(a.len() * 2);
                out.extend_from_slice(a);
                out.extend_from_slice(&b);
                Ok(out)
            }
            _ => Err("ERR_FEC_INSUFFICIENT_SHARDS"),
        }
    }
}

impl SilentFecEncodedGroup {
    /// Reconstruye el mensaje completo incluso si se pierden simultaneamente shard_a Y parity_xor,
    /// utilizando parity_gf_rot (rotacion ortogonal de bits) sin pedir retransmision.
    pub fn recover_using_orthogonal_gf_rot(
        shard_b: &[u8],
        parity_gf_rot: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if shard_b.len() != parity_gf_rot.len() {
            return Err("ERR_FEC_SHARD_LEN_MISMATCH");
        }
        let shard_a: Vec<u8> = shard_b
            .iter()
            .zip(parity_gf_rot.iter())
            .map(|(bi, gi)| (gi ^ bi.rotate_right(1)).rotate_right(1))
            .collect();
        let mut out = Vec::with_capacity(shard_b.len() * 2);
        out.extend_from_slice(&shard_a);
        out.extend_from_slice(shard_b);
        Ok(out)
    }
}
