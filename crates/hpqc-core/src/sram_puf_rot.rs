//! SRAM-PUF Hardware Root of Trust con Fuzzy Extractor (#![no_std], #![deny(unsafe_code)])
//! Genera la clave raíz de 256 bits desde las variaciones microscópicas del silicio al energizar.
//! Cero almacenamiento de claves en Flash/EEPROM: la clave solo existe mientras el chip tiene energía.

use hkdf::Hkdf;
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PUF_RAW_BYTES: usize = 224; // 1792 bits físicos -> 256 bits lógicos (7:1 TMR Hamming)
pub const PUF_KEY_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SramPufError {
    ZeroEntropyDeadSram,
    SaturatedOnesDeadSram,
    EnrollmentTampered,
    HkdfDerivationFailed,
}

/// Datos de ayuda públicos (Helper Data) almacenables en Flash sin comprometer la clave PUF
#[derive(Clone, Copy)]
pub struct SramPufHelperData {
    pub helper_mask: [u8; PUF_RAW_BYTES],
    pub commitment_sha384: [u8; 48],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SramPufHardwareRoot {
    silicon_derived_key: [u8; PUF_KEY_BYTES],
}

impl SramPufHardwareRoot {
    /// Verifica que la lectura de SRAM tenga entropía física real (ni todo ceros ni todo unos)
    fn validate_sram_entropy(raw_sram: &[u8; PUF_RAW_BYTES]) -> Result<(), SramPufError> {
        let mut ones = 0u32;
        for &b in raw_sram.iter() {
            ones += b.count_ones();
        }
        if ones < 256 {
            return Err(SramPufError::ZeroEntropyDeadSram);
        }
        if ones > (PUF_RAW_BYTES as u32 * 8) - 256 {
            return Err(SramPufError::SaturatedOnesDeadSram);
        }
        Ok(())
    }

    /// Expande 32 bytes de entropía física a 224 bytes mediante código de repetición 7x (7 bits por bit)
    fn encode_repetition_7x(seed_32: &[u8; PUF_KEY_BYTES]) -> [u8; PUF_RAW_BYTES] {
        let mut expanded = [0u8; PUF_RAW_BYTES];
        let mut bit_cursor = 0usize;

        for byte_idx in 0..PUF_KEY_BYTES {
            for bit_pos in 0..8 {
                let bit = (seed_32[byte_idx] >> bit_pos) & 1;
                for _ in 0..7 {
                    let out_byte = bit_cursor / 8;
                    let out_bit = bit_cursor % 8;
                    expanded[out_byte] |= bit << out_bit;
                    bit_cursor += 1;
                }
            }
        }
        expanded
    }

    /// Decodifica 224 bytes ruidosos votando por mayoría cada grupo de 7 bits (corrige hasta 3 errores/grupo)
    fn decode_majority_7x(noisy_codeword: &[u8; PUF_RAW_BYTES]) -> [u8; PUF_KEY_BYTES] {
        let mut recovered = [0u8; PUF_KEY_BYTES];
        let mut bit_cursor = 0usize;

        for byte_idx in 0..PUF_KEY_BYTES {
            let mut acc_byte = 0u8;
            for bit_pos in 0..8 {
                let mut ones_count = 0u8;
                for _ in 0..7 {
                    let in_byte = bit_cursor / 8;
                    let in_bit = bit_cursor % 8;
                    ones_count += (noisy_codeword[in_byte] >> in_bit) & 1;
                    bit_cursor += 1;
                }
                if ones_count >= 4 {
                    acc_byte |= 1 << bit_pos;
                }
            }
            recovered[byte_idx] = acc_byte;
        }
        recovered
    }

    fn condition_key(
        raw_secret: &[u8; PUF_KEY_BYTES],
        helper_mask: &[u8; PUF_RAW_BYTES],
    ) -> Result<[u8; PUF_KEY_BYTES], SramPufError> {
        let hk = Hkdf::<Sha384>::new(Some(helper_mask), raw_secret);
        let mut final_key = [0u8; PUF_KEY_BYTES];
        hk.expand(b"HPQC-NEXUS-V114-SRAM-PUF-ROOT", &mut final_key)
            .map_err(|_| SramPufError::HkdfDerivationFailed)?;
        Ok(final_key)
    }

    /// Fase de Enrolamiento Único en Fábrica: genera Helper Data público y la clave raíz en RAM volátil
    pub fn enroll_sram_puf(
        poweron_sram_224: &[u8; PUF_RAW_BYTES],
        factory_rng_32: &mut [u8; PUF_KEY_BYTES],
    ) -> Result<(Self, SramPufHelperData), SramPufError> {
        Self::validate_sram_entropy(poweron_sram_224)?;

        let mut codeword = Self::encode_repetition_7x(factory_rng_32);
        let mut helper_mask = [0u8; PUF_RAW_BYTES];
        for i in 0..PUF_RAW_BYTES {
            helper_mask[i] = poweron_sram_224[i] ^ codeword[i];
        }

        let final_key = Self::condition_key(factory_rng_32, &helper_mask)?;

        // Compromiso criptográfico del Helper Data para detectar manipulación en Flash
        let mut hasher = Sha384::new();
        hasher.update(b"HPQC-PUF-HELPER-COMMIT-V114");
        hasher.update(helper.helper_mask);
        hasher.update(final_key);
        let digest = hasher.finalize();

        if digest.as_slice().ct_eq(&helper.commitment_sha384).unwrap_u8() != 1 {
            let mut zero_k = final_key;
            zero_k.zeroize();
            return Err(SramPufError::EnrollmentTampered);
        }

        Ok(Self {
            silicon_derived_key: final_key,
        })
            SramPufHelperData {
                helper_mask,
                commitment_sha384,
            },
        ))
    }

    /// Reconstrucción en cada arranque frío a partir de SRAM ruidosa + Helper Data público
    pub fn reconstruct_from_noisy_sram(
        noisy_poweron_sram_224: &[u8; PUF_RAW_BYTES],
        helper: &SramPufHelperData,
    ) -> Result<Self, SramPufError> {
        Self::validate_sram_entropy(noisy_poweron_sram_224)?;

        let mut noisy_codeword = [0u8; PUF_RAW_BYTES];
        for i in 0..PUF_RAW_BYTES {
            noisy_codeword[i] = noisy_poweron_sram_224[i] ^ helper.helper_mask[i];
        }

        let mut recovered_seed = Self::decode_majority_7x(&noisy_codeword);
        noisy_codeword.zeroize();

        let final_key = Self::condition_key(&recovered_seed, &helper.helper_mask)?;
        recovered_seed.zeroize();

        let mut hasher = Sha384::new();
        hasher.update(b"HPQC-PUF-HELPER-COMMIT-V114");
        hasher.update(helper.helper_mask);
        hasher.update(final_key);
        let digest = hasher.finalize();

        let mut valid = true;
        for i in 0..48 {
            valid &= digest[i] == helper.commitment_sha384[i];
        }
        if !valid {
            let mut zero_k = final_key;
            zero_k.zeroize();
            return Err(SramPufError::EnrollmentTampered);
        }

        Ok(Self {
            silicon_derived_key: final_key,
        })
    }

    pub fn root_key(&self) -> &[u8; PUF_KEY_BYTES] {
        &self.silicon_derived_key
    }
}
