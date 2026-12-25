//! Writes the files made from `proto/`.

fn main() {
    for (path, content) in hs_proto_gen::made() {
        std::fs::write(&path, content).expect("a file that can be written");
        println!("{}", path.canonicalize().unwrap_or(path).display());
    }
}
