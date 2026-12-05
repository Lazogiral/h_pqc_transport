//! Segmentacion Fisica Absoluta por Colores Red / Black (Capa D, V37.0.0)
//! Impide por sistema de tipos y barrera de bus que datos en claro (Red) toquen la red (Black)
//! o que un procesador de red comprometido (Black) lea memoria de mando (Red).

use crate::shield::AeadEngine;
use zeroize::Zeroizing;

pub struct RedPlaintextBus {
    classified_command: Zeroizing<Vec<u8>>,
}

pub struct BlackCiphertextBus {
    sealed_wire_frame: Vec<u8>,
}

impl RedPlaintextBus {
    pub fn new_classified(cmd: &[u8]) -> Self {
        Self { classified_command: Zeroizing::new(cmd.to_vec()) }
    }

    /// Unica puerta permitida para cruzar de Red -> Black: cifrado AEAD obligatorio
    pub fn cross_to_black_via_crypto_bridge(&self, engine: &mut AeadEngine) -> Result<BlackCiphertextBus, &'static str> {
        let sealed = engine.seal_frame(&self.classified_command)?;
        Ok(BlackCiphertextBus { sealed_wire_frame: sealed })
    }
}

impl BlackCiphertextBus {
    pub fn wire_bytes(&self) -> &[u8] {
        &self.sealed_wire_frame
    }

    /// Unica puerta permitida para cruzar de Black -> Red: verificacion de autenticidad AEAD
    pub fn cross_to_red_via_crypto_bridge(&self, engine: &mut AeadEngine) -> Result<RedPlaintextBus, &'static str> {
        let plain = engine.open_frame(&self.sealed_wire_frame)?;
        Ok(RedPlaintextBus { classified_command: plain })
    }
}

impl RedPlaintextBus {
    /// Transicion lineal destructiva: consume el mensaje en claro (ZeroizeOnDrop inmediato)
    /// en el mismo instante en que nace el marco cifrado del dominio Black.
    pub fn consume_and_cross_to_black(
        self,
        engine: &mut AeadEngine,
    ) -> Result<BlackCiphertextBus, &'static str> {
        let black = self.cross_to_black_via_crypto_bridge(engine)?;
        drop(self); // Destruccion determinista del bufer en claro en el dominio Red
        Ok(black)
    }
}
