//! A damaged compiled file whose checksum fits by accident or intent.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use tipiti_filter::{Compiler, DomainSet, Rule, Scope};
use xxhash_rust::xxh3::xxh3_64_with_seed;

/// Where the file keeps the checksum of everything after it.
const CHECKSUM: std::ops::Range<usize> = 24..32;

/// An intact file to damage. Random bytes would never get past the header.
/// It has enough rules for several buckets.
static INTACT: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut compiler = Compiler::new(7, vec!["one".into(), "two".into()]);
    for n in 0..240u8 {
        let domain = format!("n{}.example", n / 2);
        let scope = [Scope::Suffix, Scope::Exact, Scope::Subdomains][usize::from(n % 3)];
        compiler.add_rule(n % 2, Rule { domain: &domain, scope, allow: n % 5 == 0, important: n % 7 == 0 });
    }
    let path = std::env::temp_dir().join(format!("tipiti-fuzz-{}.bin", std::process::id()));
    compiler.write(&path).expect("the file can be written");
    std::fs::read(&path).expect("the file can be read")
});

fuzz_target!(|damage: (Vec<(u16, u64)>, Vec<(u16, u8)>, u16)| {
    let (words, single, cut) = damage;
    let mut bytes = INTACT.clone();
    let length = bytes.len();
    for (at, word) in words {
        let at = usize::from(at) % (length / 8) * 8;
        bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }
    for (at, byte) in single {
        bytes[usize::from(at) % length] = byte;
    }
    bytes.truncate(length - usize::from(cut) % 64);
    let checksum = xxh3_64_with_seed(&bytes[CHECKSUM.end..], 0);
    bytes[CHECKSUM].copy_from_slice(&checksum.to_le_bytes());

    let Ok(set) = DomainSet::from_bytes(bytes.into()) else { return };
    for n in 0..32 {
        let name = format!("a.n{n}.example");
        for name in [name.as_str(), &name[2..]] {
            if let Some(hit) = set.lookup(name.as_bytes(), u64::MAX) {
                hit.rule(name);
            }
        }
    }
});
