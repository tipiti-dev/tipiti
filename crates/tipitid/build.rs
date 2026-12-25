//! Link options of the daemon.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // Packs 440 KB of relocations into 5 KB. musl can apply them since 1.2.4,
    // and Rust brings a newer one for static programs. With glibc the program
    // would no longer start before version 2.36. GNU ld only warns about an
    // option it does not know, so CI looks for the result.
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|libc| libc == "musl") {
        println!("cargo::rustc-link-arg-bins=-Wl,-z,pack-relative-relocs");
    }
}
