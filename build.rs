use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=index.html");

    println!("cargo:rustc-link-arg=-Tlinkall.x");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let out_dir = env::var("OUT_DIR").unwrap();
    let dest = Path::new(&out_dir).join("version_marker.rs");

    let marker = format!(
        "#[used]\n#[unsafe(link_section = \".rodata\")]\npub static OPENPKE_VER_MARKER: &[u8] = b\"OPENPKE_VER:{}\\0\";\n",
        ver
    );
    fs::write(dest, marker).expect("Failed to write version_marker.rs");
}
