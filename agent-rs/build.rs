// Embeds the licence-verification public key. Release builds set AG_LICENSE_PUBKEY (hex, 32 bytes);
// otherwise the committed development key is used and the binary reports it.
fn main() {
    println!("cargo:rerun-if-env-changed=AG_LICENSE_PUBKEY");
    println!("cargo:rerun-if-changed=keys/dev-license.pub");
    let (key, dev) = match std::env::var("AG_LICENSE_PUBKEY") {
        Ok(k) if !k.trim().is_empty() => (k.trim().to_string(), false),
        _ => (std::fs::read_to_string("keys/dev-license.pub").expect("keys/dev-license.pub").trim().to_string(), true),
    };
    assert!(key.len() == 64 && key.chars().all(|c| c.is_ascii_hexdigit()), "AG_LICENSE_PUBKEY must be 64 hex chars");
    println!("cargo:rustc-env=AG_LICENSE_PUBKEY_HEX={key}");
    println!("cargo:rustc-env=AG_LICENSE_DEV={}", if dev { "1" } else { "0" });
}
