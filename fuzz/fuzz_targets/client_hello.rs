//! The first bytes of a TLS connection.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tipiti_proxy::hello::{Parsed, parse};

fuzz_target!(|bytes: &[u8]| {
    let whole = parse(bytes);
    if let Parsed::Hello(hello) = &whole
        && let Some(name) = &hello.server_name
    {
        assert_eq!(*name, name.to_ascii_lowercase(), "names are compared in lowercase");
    }
    // Bytes arrive in pieces, and an early piece must not decide differently.
    if whole != Parsed::NotTls
        && let Some((_, start)) = bytes.split_last()
    {
        let early = parse(start);
        assert!(early == Parsed::Partial || early == whole, "{early:?} became {whole:?}");
    }
});
