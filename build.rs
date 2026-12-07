use std::{env, fs, path::Path, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=index.html");
    println!("cargo:rustc-link-arg=-Tlinkall.x");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let out_dir = env::var("OUT_DIR").unwrap();
    let out_path = Path::new(&out_dir);

    // 1. Version marker embedded in .rodata for OTA binary inspection
    let marker = format!(
        "#[used]\n#[unsafe(link_section = \".rodata\")]\npub static OPENPKE_VER_MARKER: &[u8] = b\"OPENPKE_VER:{}\\0\";\n",
        ver
    );
    fs::write(out_path.join("version_marker.rs"), marker)
        .expect("Failed to write version_marker.rs");

    // 2. Deterministic Gzip compression + SHA-256 ETag for embedded web dashboard
    let gz_path = out_path.join("index.html.gz");
    let rs_path = out_path.join("dashboard_gz.rs");
    let py_script = r#"
import gzip, hashlib, pathlib, sys
raw_html = pathlib.Path("index.html").read_text(encoding="utf-8")
minified_html = "\n".join(line.strip() for line in raw_html.splitlines() if line.strip())
src = minified_html.encode("utf-8")
gz_dst = pathlib.Path(sys.argv[1])
rs_dst = pathlib.Path(sys.argv[2])
with gz_dst.open("wb") as raw_f:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, compresslevel=9, mtime=0) as gz:
        gz.write(src)
gz_bytes = gz_dst.read_bytes()
etag = hashlib.sha256(gz_bytes).hexdigest()
rs_dst.write_text(
    f'pub static INDEX_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));\n'
    f'pub static INDEX_HTML_ETAG: &str = "\\"{etag}\\"";\n'
)
"#;

    let status = Command::new("python3")
        .args(["-c", py_script, gz_path.to_str().unwrap(), rs_path.to_str().unwrap()])
        .status()
        .expect("Failed to invoke python3 during build.rs");
    assert!(status.success(), "Dashboard gzip compression failed");
}
