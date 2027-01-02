//! Which of two versions of Ampulex is the later one.

/// The numbers, and the parts of a version before the release, as in `1.2.0-rc.1`.
type Version<'a> = ([u64; 3], Vec<&'a str>);

fn parse(text: &str) -> Option<Version<'_>> {
    // What comes after `+` does not count.
    let text = text.split('+').next()?;
    let (numbers, before_release) = text.split_once('-').map_or((text, None), |(n, rest)| (n, Some(rest)));
    let mut numbers = numbers.split('.').map(|number| number.parse().ok());
    let version = [numbers.next()??, numbers.next()??, numbers.next()??];
    let before_release = before_release.map_or_else(Vec::new, |rest| rest.split('.').collect());
    numbers.next().is_none().then_some((version, before_release))
}

/// In the order of Semantic Versioning: `1.0.0-rc.2`, `1.0.0-rc.10`, `1.0.0`.
fn is_later(a: &Version<'_>, b: &Version<'_>) -> bool {
    // A number comes before a word, and a release after everything before it.
    let rank = |(numbers, before_release): &Version<'_>| {
        let parts = before_release.iter().map(|part| match part.parse::<u64>() {
            Ok(number) => (false, number, String::new()),
            Err(_) => (true, 0, (*part).to_owned()),
        });
        (*numbers, before_release.is_empty(), parts.collect::<Vec<_>>())
    };
    rank(a) > rank(b)
}

/// Refuses a backup of a later version than `own`.
pub fn check(backup: &str, own: &str) -> Result<(), String> {
    let Some(made_by) = parse(backup) else {
        return Err(format!("invalid version in the backup: {backup:?} | expected: one such as {own}"));
    };
    if parse(own).is_some_and(|own| is_later(&made_by, &own)) {
        return Err(format!(
            "the backup is from Ampulex {backup}, which is newer than this {own} | expected: {own} or older. \
             Update Ampulex first"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_have_the_order_of_their_releases() {
        let ascending = [
            "0.1.0-alpha",
            "0.1.0-alpha.1",
            "0.1.0-rc.1",
            "0.1.0-rc.2",
            "0.1.0-rc.10",
            "0.1.0",
            "0.1.1",
            "0.2.0",
            "0.10.0",
            "1.0.0-1",
            "1.0.0-rc",
            "1.0.0",
        ];
        for (n, older) in ascending.iter().enumerate() {
            assert_eq!(check(older, older), Ok(()), "the same version {older}");
            for newer in &ascending[n + 1..] {
                assert_eq!(check(older, newer), Ok(()), "a backup of {older} with {newer}");
                let error = check(newer, older).unwrap_err();
                assert!(error.contains(newer) && error.contains(older), "{error} | expected: both versions");
            }
        }
        assert_eq!(check("0.1.0+build.7", "0.1.0"), Ok(()));
    }

    #[test]
    fn nonsense_is_no_version() {
        for text in ["", "1", "1.2", "1.2.3.4", "1.x.3", "latest"] {
            assert!(check(text, "0.1.0").unwrap_err().contains("invalid version"), "{text:?}");
        }
    }
}
