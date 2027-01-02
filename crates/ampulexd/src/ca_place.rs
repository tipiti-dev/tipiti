//! Which directory has the CA of this installation.

use crate::app::Paths;
use std::path::{Path, PathBuf};

/// The certificate and the key of the root, as `ampulex-ca` names them.
pub const CA_FILES: [&str; 2] = ["root-cert.pem", "root-key.pem"];

/// Where the CA of this installation is, if it has one.
pub fn ca_directory(paths: &Paths) -> Result<Option<PathBuf>, String> {
    // The proxy keeps its files beside the data directory when it has a user of
    // its own, and inside it otherwise.
    let [beside, inside] = [true, false].map(|is_isolated| paths.proxy(is_isolated));
    let holds_ca = |directory: &Path| {
        for file in CA_FILES {
            let file = directory.join(file);
            // A directory that cannot be looked into may hold the CA in use.
            if file.try_exists().map_err(|e| format!("cannot look for {}: {e}", file.display()))? {
                return Ok::<_, String>(true);
            }
        }
        Ok(false)
    };
    let in_beside = holds_ca(&beside)?;
    match (in_beside, beside != inside && holds_ca(&inside)?) {
        // One is left over from before, and nothing tells which.
        (true, true) => Err(format!(
            "there is a CA in {} and in {} | expected: one. Name the directory that the daemon uses with \
             --proxy-data, or delete the other",
            beside.display(),
            inside.display()
        )),
        (true, false) => Ok(Some(beside)),
        (false, true) => Ok(Some(inside)),
        (false, false) => Ok(None),
    }
}

#[cfg(all(test, feature = "proxy"))]
#[test]
fn the_ca_has_the_file_names_of_the_proxy() {
    assert_eq!(CA_FILES, [ampulex_proxy::ROOT_CERT, ampulex_proxy::ROOT_KEY]);
}
