//! Red de Malla Organica sin Direcciones IP (Routing por Acertijos Criptograficos - V35.0.0)
//! Ningun paquete contiene IP origen ni destino: solo un acertijo HMAC-SHA384 efimero que
//! unicamente el nodo receptor legitimo puede resolver en tiempo constante.

use ring::{hmac, rand::{SecureRandom, SystemRandom}};
use subtle::ConstantTimeEq;

pub struct EphemeralPuzzlePacket {
    pub cosmic_nonce: [u8; 24],
    pub receiver_puzzle_tag: [u8; 48],
    pub encrypted_cell: Vec<u8>,
}

impl EphemeralPuzzlePacket {
    pub fn mint_for_recipient(
        recipient_ephemeral_secret: &[u8; 32],
        encrypted_cell: Vec<u8>,
    ) -> Result<Self, &'static str> {
        let mut cosmic_nonce = [0u8; 24];
        SystemRandom::new().fill(&mut cosmic_nonce).map_err(|_| "ERR_RNG_MESH")?;
        let key = hmac::Key::new(hmac::HMAC_SHA384, recipient_ephemeral_secret);
        let tag = hmac::sign(&key, &cosmic_nonce);
        let mut receiver_puzzle_tag = [0u8; 48];
        receiver_puzzle_tag.copy_from_slice(tag.as_ref());
        Ok(Self { cosmic_nonce, receiver_puzzle_tag, encrypted_cell })
    }

    /// Evalua en tiempo constante si el acertijo pertenece a este nodo (sin revelar identidad en red)
    pub fn solve_puzzle_constant_time(&self, my_ephemeral_secret: &[u8; 32]) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA384, my_ephemeral_secret);
        let expected = hmac::sign(&key, &self.cosmic_nonce);
        expected.as_ref().ct_eq(&self.receiver_puzzle_tag).unwrap_u8() == 1
    }
}
