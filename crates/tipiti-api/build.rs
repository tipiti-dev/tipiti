//! Compresses the built panel and lists it as a table of embedded files.

use std::{
    env,
    fmt::Write as _,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

fn files(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() { files(&path, found) } else { found.push(path) }
    }
}

fn main() {
    let dist = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../ui/dist");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed={}", dist.display());
    println!("cargo:rerun-if-changed=build.rs");

    let mut found = Vec::new();
    if env::var_os("CARGO_FEATURE_PANEL").is_some() {
        files(&dist, &mut found);
        found.sort();
    }
    let mut table = String::from("pub static ASSETS: &[(&str, &[u8])] = &[\n");
    for (n, path) in found.iter().enumerate() {
        let name = path.strip_prefix(&dist).unwrap().to_string_lossy().replace('\\', "/");
        let compressed = out.join(format!("asset{n}.gz"));
        let mut encoder = flate2::GzBuilder::new()
            .write(fs::File::create(&compressed).unwrap(), flate2::Compression::best());
        encoder.write_all(&fs::read(path).unwrap()).unwrap();
        encoder.finish().unwrap();
        writeln!(table, "    ({name:?}, include_bytes!({:?})),", compressed.display().to_string()).unwrap();
    }
    table.push_str("];\n");
    fs::write(out.join("assets.rs"), table).unwrap();
}
