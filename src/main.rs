fn main() {
    std::panic::set_hook(Box::new(|_| {
        let _ = h_pqc_transport::perimeter_lockdown::enforce_process_perimeter_locks();
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        std::process::abort();
    }));
    let _ = h_pqc_transport::perimeter_lockdown::enforce_process_perimeter_locks();
    let _ = h_pqc_transport::memory_guard::disable_process_core_dumps();
    println!("HPQC-NEXUS V125.0.0 Sovereign Post-Quantum Transport Engine.");
    println!("Use the operational binary: nexus_live");
}
