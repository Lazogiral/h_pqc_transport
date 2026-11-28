use crate::shield::AeadEngine;
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::sleep;
use zeroize::{Zeroize, Zeroizing};

pub const WIRE_MTU: usize = 1024;
const CRYPTO_OVERHEAD: usize = 24;
const INTERNAL_FRAME_SIZE: usize = WIRE_MTU - CRYPTO_OVERHEAD; // 1000B
const HEADER_SIZE: usize = 11;
pub const MAX_CHUNK_CAPACITY: usize = INTERNAL_FRAME_SIZE - HEADER_SIZE; // 989B

pub const PACKET_TYPE_CHAFF: u8 = 0x00;
pub const PACKET_TYPE_DATA: u8 = 0x01;

#[derive(Clone, Copy)]
pub struct StealthProfile {
    /// Retraso mínimo y máximo en microsegundos antes de transmitir un datagrama
    pub min_timing_jitter_us: u64,
    pub max_timing_jitter_us: u64,
    /// Probabilidad (0 a 100) de inyectar un paquete Chaff adicional tras un paquete real
    pub chaff_probability_pct: u8,
    /// Rango en milisegundos para envío de Chaff autónomo durante silencios de red
    pub idle_chaff_min_ms: u64,
    pub idle_chaff_max_ms: u64,
}

impl Default for StealthProfile {
    fn default() -> Self {
        Self {
            min_timing_jitter_us: 250,   // 0.25 ms
            max_timing_jitter_us: 4500,  // 4.50 ms
            chaff_probability_pct: 35,   // 35% de probabilidad estocástica de ruido extra
            idle_chaff_min_ms: 15,
            idle_chaff_max_ms: 120,
        }
    }
}

pub enum DecapsulatedItem {
    Chaff,
    DataFragment {
        seq_idx: u32,
        total_frags: u32,
        payload: Zeroizing<Vec<u8>>,
    },
}

pub struct CovertTransport;

impl CovertTransport {
    /// Genera un entero aleatorio criptográficamente seguro en el rango [min, max]
    pub fn csprng_range(min: u64, max: u64) -> Result<u64, &'static str> {
        if min >= max {
            return Ok(min);
        }
        let rng = SystemRandom::new();
        let mut buf = [0u8; 8];
        rng.fill(&mut buf).map_err(|_| "ERR_CSPRNG_FAILURE")?;
        let val = u64::from_le_bytes(buf);
        Ok(min + (val % (max - min + 1)))
    }

    pub fn encapsulate_stream(
        engine: &mut AeadEngine,
        raw_payload: &[u8],
    ) -> Result<Vec<[u8; WIRE_MTU]>, &'static str> {
        let rng = SystemRandom::new();
        let chunks: Vec<&[u8]> = if raw_payload.is_empty() {
            vec![&[]]
        } else {
            raw_payload.chunks(MAX_CHUNK_CAPACITY).collect()
        };

        let total_fragments = chunks.len() as u32;
        let mut wire_packets = Vec::with_capacity(chunks.len());

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut plain_frame = [0u8; INTERNAL_FRAME_SIZE];

            plain_frame[0] = PACKET_TYPE_DATA;
            plain_frame[1..5].copy_from_slice(&(idx as u32).to_be_bytes());
            plain_frame[5..9].copy_from_slice(&total_fragments.to_be_bytes());
            plain_frame[9..11].copy_from_slice(&(chunk.len() as u16).to_be_bytes());

            let data_end = HEADER_SIZE + chunk.len();
            plain_frame[HEADER_SIZE..data_end].copy_from_slice(chunk);

            if data_end < INTERNAL_FRAME_SIZE {
                rng.fill(&mut plain_frame[data_end..INTERNAL_FRAME_SIZE])
                    .map_err(|_| "ERR_CSPRNG_FAILURE")?;
            }

            let sealed = engine.seal_frame(&plain_frame)?;
            plain_frame.zeroize(); // Purga inmediata del frame plano en stack

            let mut fixed_packet = [0u8; WIRE_MTU];
            fixed_packet.copy_from_slice(&sealed);
            wire_packets.push(fixed_packet);
        }

        Ok(wire_packets)
    }

    pub fn generate_chaff_packet(engine: &mut AeadEngine) -> Result<[u8; WIRE_MTU], &'static str> {
        let rng = SystemRandom::new();
        let mut plain_frame = [0u8; INTERNAL_FRAME_SIZE];

        rng.fill(&mut plain_frame).map_err(|_| "ERR_CSPRNG_FAILURE")?;
        plain_frame[0] = PACKET_TYPE_CHAFF;

        let sealed = engine.seal_frame(&plain_frame)?;
        plain_frame.zeroize();

        let mut fixed_packet = [0u8; WIRE_MTU];
        fixed_packet.copy_from_slice(&sealed);
        Ok(fixed_packet)
    }

    /// Descifra un único datagrama de red de 1024B distinguiendo Chaff de Datos reales
    pub fn decapsulate_single_packet(
        engine: &mut AeadEngine,
        packet: &[u8; WIRE_MTU],
    ) -> Result<DecapsulatedItem, &'static str> {
        let plain_frame = engine.open_frame(packet)?;
        if plain_frame.len() != INTERNAL_FRAME_SIZE {
            return Err("ERR_CORRUPTED_INTERNAL_FRAME");
        }

        match plain_frame[0] {
            PACKET_TYPE_CHAFF => Ok(DecapsulatedItem::Chaff),
            PACKET_TYPE_DATA => {
                let seq_idx = u32::from_be_bytes(plain_frame[1..5].try_into().unwrap());
                let total_frags = u32::from_be_bytes(plain_frame[5..9].try_into().unwrap());
                let payload_len = u16::from_be_bytes(plain_frame[9..11].try_into().unwrap()) as usize;

                if payload_len > MAX_CHUNK_CAPACITY {
                    return Err("ERR_MALFORMED_PAYLOAD_LENGTH");
                }

                let data = Zeroizing::new(plain_frame[HEADER_SIZE..HEADER_SIZE + payload_len].to_vec());
                Ok(DecapsulatedItem::DataFragment {
                    seq_idx,
                    total_frags,
                    payload: data,
                })
            }
            _ => Err("ERR_UNKNOWN_PACKET_TYPE"),
        }
    }

    /// Transmite datos por red UDP aplicando Timing Jitter y Chaff Jitter estocástico
    pub async fn send_stealth_udp(
        socket: &UdpSocket,
        engine: &Arc<Mutex<AeadEngine>>,
        payload: &[u8],
        profile: StealthProfile,
    ) -> Result<usize, &'static str> {
        let packets = {
            let mut guard = engine.lock().await;
            Self::encapsulate_stream(&mut guard, payload)?
        };

        let mut total_sent = 0;

        for pkt in packets {
            // 1. Timing Jitter pre-transmisión
            let delay_us = Self::csprng_range(profile.min_timing_jitter_us, profile.max_timing_jitter_us)?;
            sleep(Duration::from_micros(delay_us)).await;

            socket.send(&pkt).await.map_err(|_| "ERR_UDP_SEND")?;
            total_sent += 1;

            // 2. Chaff Jitter estocástico post-paquete
            let roll = Self::csprng_range(1, 100)? as u8;
            if roll <= profile.chaff_probability_pct {
                let chaff_delay = Self::csprng_range(profile.min_timing_jitter_us, profile.max_timing_jitter_us)?;
                sleep(Duration::from_micros(chaff_delay)).await;

                let chaff_pkt = {
                    let mut guard = engine.lock().await;
                    Self::generate_chaff_packet(&mut guard)?
                };
                socket.send(&chaff_pkt).await.map_err(|_| "ERR_UDP_SEND_CHAFF")?;
                total_sent += 1;
            }
        }

        Ok(total_sent)
    }

    /// Tarea en segundo plano que mantiene un flujo constante de Chaff Jitter durante inactividad
    pub async fn spawn_background_chaff_generator(
        socket: Arc<UdpSocket>,
        engine: Arc<Mutex<AeadEngine>>,
        profile: StealthProfile,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let wait_ms = Self::csprng_range(profile.idle_chaff_min_ms, profile.idle_chaff_max_ms)
                    .unwrap_or(50);
                sleep(Duration::from_millis(wait_ms)).await;

                let chaff_res = {
                    let mut guard = engine.lock().await;
                    Self::generate_chaff_packet(&mut guard)
                };

                if let Ok(chaff_pkt) = chaff_res {
                    if socket.send(&chaff_pkt).await.is_err() {
                        break; // Socket cerrado
                    }
                }
            }
        })
    }
}
