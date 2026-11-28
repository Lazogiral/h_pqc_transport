#![no_main]
use libfuzzer_sys::fuzz_target;
use h_pqc_transport::wire_handshake::StatelessCookieManager;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fuzz_target!(|data: &[u8]| {
    let mgr = StatelessCookieManager::new();
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 9000);
    let mut c_nonce = [0u8; 16];
    let mut s_nonce = [0u8; 16];
    if data.len() >= 32 {
        c_nonce.copy_from_slice(&data[..16]);
        s_nonce.copy_from_slice(&data[16..32]);
        let _ = mgr.verify_cookie(peer, &c_nonce, &s_nonce, &data[32..]);
    } else {
        let _ = mgr.verify_cookie(peer, &c_nonce, &s_nonce, data);
    }
});
