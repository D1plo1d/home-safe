//! Writes the files made from `proto/`.

fn main() {
    hs_proto_gen::write(hs_proto_gen::made());
}
