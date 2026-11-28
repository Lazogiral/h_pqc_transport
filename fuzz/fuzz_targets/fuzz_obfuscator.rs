#![no_main]
use libfuzzer_sys::fuzz_target;
use h_pqc_transport::obfuscator::WireObfuscator;

fuzz_target!(|data: &[u8]| {
    let obf = WireObfuscator::new([0x5Au8; 32]);
    let mut pkt = [0u8; 1024];
    let n = data.len().min(1024);
    pkt[..n].copy_from_slice(&data[..n]);
    let _ = obf.uncloak_packet(&pkt);
});
