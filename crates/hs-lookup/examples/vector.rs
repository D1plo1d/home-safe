//! Writes the record the lookup server is tested against:
//! `cargo run -p hs-lookup --example vector > services/lookup/test/vector.json`.

fn main() {
    let token = [1u8; hs_lookup::TOKEN_LEN];
    let keys = hs_lookup::Keys::new(&token);
    let addresses = [2, 1, 187, 4, 192, 168, 1, 23];
    let update = keys.update(1_797_000_000_000, &addresses).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!(
        "{{\n  \"token\": \"{}\",\n  \"id\": \"{}\",\n  \"mac\": \"{}\",\n  \"addresses\": \"{}\",\n  \"update\": \"{}\"\n}}",
        hex(&token),
        keys.id_hex(),
        hex(keys.mac.expose()),
        hex(&addresses),
        hex(&update)
    );
}
