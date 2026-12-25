fn main() {
    println!("cargo:rerun-if-changed=assets/dogana.rc");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        let _ = embed_resource::compile("assets/dogana.rc", embed_resource::NONE);
    }
}
