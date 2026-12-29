//! Gives the Windows program its icon. `assets/cvcli.res` is made by `scripts/logo-images.py`.

fn main() {
    println!("cargo:rerun-if-changed=assets/cvcli.res");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let dir = std::env::var("CARGO_MANIFEST_DIR").expect("set by Cargo");
        println!("cargo:rustc-link-arg-bins={dir}/assets/cvcli.res");
    }
}
