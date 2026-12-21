fn main() {
    std::panic::set_hook(Box::new(|_| {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        std::process::abort();
    }));
    let _ = h_pqc_transport::perimeter_lockdown::enforce_process_perimeter_locks();
    println!("HPQC-NEXUS V101.0.0 Sovereign Post-Quantum Tactical Transport Engine.");
    println!("Use the operational tactical binary: nexus_live");
}
