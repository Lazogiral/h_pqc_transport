//! Candados Perimetrales Externos V56.0.0 (Sin alterar el nucleo hpqc-core):
//! 1. Bloqueo anti-depuracion y cero core-dumps (PR_SET_DUMPABLE = 0 + RLIMIT_CORE = 0).
//! 2. Limpieza de variables de entorno de inyeccion dinamica (LD_PRELOAD, LD_AUDIT, etc.).
//! 3. Filtro perimetral anti-repeticion con ventana deslizante de 64 bits y limite de tamano.

pub struct ProcessLockdownReport {
    pub dumpable_disabled: bool,
    pub core_limit_zeroed: bool,
    pub purged_env_vars: usize,
}

/// Aplica los Candados 1 y 2 al arrancar el proceso antes de tocar cualquier secreto
pub fn enforce_process_perimeter_locks() -> ProcessLockdownReport {
    let vars_peligrosas = [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "DYLD_INSERT_LIBRARIES",
    ];
    let mut purged_env_vars = 0usize;
    for var in vars_peligrosas {
        if std::env::var_os(var).is_some() {
            std::env::remove_var(var);
            purged_env_vars += 1;
        }
    }

    #[cfg(target_os = "linux")]
    let (dumpable_disabled, core_limit_zeroed) = unsafe {
        let d = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
        let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        let c = libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0;
        (d, c)
    };

    #[cfg(not(target_os = "linux"))]
    let (dumpable_disabled, core_limit_zeroed) = (false, false);

    ProcessLockdownReport {
        dumpable_disabled,
        core_limit_zeroed,
        purged_env_vars,
    }
}

/// Candado 3: Escudo perimetral de red con limite de tamano y ventana deslizante anti-repeticion (64 paquetes)
pub struct PerimeterAntiReplayGate {
    pub max_frame_bytes: usize,
    highest_seq: u64,
    replay_bitmap: u64,
    initialized: bool,
}

impl PerimeterAntiReplayGate {
    pub const fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            highest_seq: 0,
            replay_bitmap: 0,
            initialized: false,
        }
    }

    pub fn inspect_incoming_frame(&mut self, seq: u64, frame: &[u8]) -> Result<(), &'static str> {
        if frame.is_empty() || frame.len() > self.max_frame_bytes {
            return Err("ERR_PERIMETER_INVALID_FRAME_SIZE_DROPPED");
        }
        if !self.initialized {
            self.highest_seq = seq;
            self.replay_bitmap = 1;
            self.initialized = true;
            return Ok(());
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.replay_bitmap = if shift >= 64 { 1 } else { (self.replay_bitmap << shift) | 1 };
            self.highest_seq = seq;
            Ok(())
        } else {
            let diff = self.highest_seq - seq;
            if diff >= 64 {
                return Err("ERR_PERIMETER_STALE_PACKET_OUTSIDE_WINDOW");
            }
            let mask = 1u64 << diff;
            if (self.replay_bitmap & mask) != 0 {
                return Err("ERR_PERIMETER_REPLAY_PACKET_BLOCKED");
            }
            self.replay_bitmap |= mask;
            Ok(())
        }
    }
}
