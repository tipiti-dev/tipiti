//! Filter lists. Domain rules compile into a compact sorted set that DNS and
//! the proxy share; URL and cosmetic rules live behind the `url` feature.

mod compile;
mod parse;
mod set;
#[cfg(feature = "url")]
pub mod url;

pub use compile::{CompileError, Compiler, Inspection, ListCount, Plan, inspect_list, url_hash_of_nothing};
pub use parse::{PARSER_REVISION, Rule, Scope, is_domain_rule, parse_line};
pub use set::{DomainSet, FormatError, Hit};
