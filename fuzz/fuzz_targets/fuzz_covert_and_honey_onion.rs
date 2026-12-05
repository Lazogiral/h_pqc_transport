#![no_main]
use libfuzzer_sys::fuzz_target;
use h_pqc_transport::{
    covert_mimicry::{CovertMimicryProfile, CovertProtocolCamouflage},
    tempest_shield::{TempestTerminalShield, TEMPEST_INPUT_BLOCK},
};

fuzz_target!(|data: &[u8]| {
    let cam = CovertProtocolCamouflage::new([0x5Au8; 32], CovertMimicryProfile::QuicRfc9000ShortHeader);
    let _ = cam.decapsulate_covert(1, data);
    if data.len() == TEMPEST_INPUT_BLOCK {
        let mut blk = [0u8; TEMPEST_INPUT_BLOCK];
        blk.copy_from_slice(data);
        let _ = TempestTerminalShield::extract_payload(&blk);
    }
});
