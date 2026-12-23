//! A Home Secure device that is no more than a switch, on a host. See the
//! library for what it does and how to use it.
//!
//! `HS_APP_PAD` makes its app larger by so many bytes, for tests: a product's
//! can be a hundred times the size of the switch's.

fn main() {
    let mut product = device_sim::Product::default();
    if let Some(more) = std::env::var("HS_APP_PAD")
        .ok()
        .and_then(|n| n.parse().ok())
    {
        let mut app = product.app.to_vec();
        app.extend_from_slice(b"\n<!-- ");
        // Not something that shrinks.
        app.extend((0..more).map(|i: u32| b'a' + (i.wrapping_mul(2_654_435_761) >> 27) as u8 % 26));
        app.extend_from_slice(b" -->\n");
        product.app = app.leak();
    }
    device_sim::run(product)
}
