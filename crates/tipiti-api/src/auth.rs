//! Password, sessions, API tokens and the one-time setup token.

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, pbkdf2, rand};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt::Write as _,
    fs, io,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    path::PathBuf,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tipiti_protocol::api::{ApiToken, CreatedToken};

/// OWASP's recommendation for PBKDF2-HMAC-SHA256. It needs no extra memory,
/// which matters on a router.
const ITERATIONS: NonZeroU32 = NonZeroU32::new(if cfg!(test) { 1_000 } else { 600_000 }).unwrap();
pub const MIN_PASSWORD: usize = 8;
const MAX_PASSWORD: usize = 1024;
const MAX_SESSIONS: usize = 64;
const MAX_TOKENS: usize = 64;
/// Wrong passwords from one address before it has to wait.
const FREE_ATTEMPTS: u32 = 5;
const MAX_LOCKOUT: Duration = Duration::from_secs(300);
const MAX_TRACKED: usize = 1024;

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<PasswordHash>,
    #[serde(default)]
    tokens: Vec<StoredToken>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PasswordHash {
    iterations: NonZeroU32,
    salt: String,
    hash: String,
}

#[derive(Serialize, Deserialize)]
struct StoredToken {
    id: String,
    name: String,
    created: u64,
    /// SHA-256. Tokens are random, so a slow hash would add nothing.
    hash: String,
}

struct Session {
    csrf: String,
    expires: Instant,
}

#[derive(Clone, Copy)]
struct Attempts {
    failures: u32,
    retry_at: Instant,
}

#[derive(Default)]
struct State {
    stored: Stored,
    /// Keyed by the hash of the cookie, so memory dumps hold no usable cookie.
    sessions: HashMap<String, Session>,
    attempts: HashMap<IpAddr, Attempts>,
    setup_token: Option<String>,
}

pub struct Auth {
    path: PathBuf,
    /// Token of the local command-line client.
    local_token: String,
    state: Mutex<State>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Wrong,
    /// Seconds to wait.
    Locked(u64),
    AlreadySetUp,
    Weak,
    Storage(String),
}

pub struct NewSession {
    pub cookie: String,
    pub csrf: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Hexadecimal secret from the system's random generator.
fn secret<const N: usize>() -> String {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).expect("the system random generator must work; secrets depend on it");
    hex(&bytes)
}

fn sha256(text: &str) -> String {
    hex(digest::digest(&digest::SHA256, text.as_bytes()).as_ref())
}

/// Compares secrets without revealing where they differ.
pub fn same(a: &str, b: &str) -> bool {
    verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

fn hash_password(password: &str) -> PasswordHash {
    let salt = secret::<16>();
    let mut hash = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, ITERATIONS, salt.as_bytes(), password.as_bytes(), &mut hash);
    PasswordHash { iterations: ITERATIONS, salt, hash: hex(&hash) }
}

fn verify_password(password: &str, stored: &PasswordHash) -> bool {
    let (salt, hash) = (stored.salt.as_bytes(), unhex(&stored.hash));
    password.len() <= MAX_PASSWORD
        && pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, stored.iterations, salt, password.as_bytes(), &hash)
            .is_ok()
}

/// One device can use any address of its IPv6 network, so attempts count for
/// the whole /64.
fn household(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V4(_) => client,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)).into(),
    }
}

impl Auth {
    /// Loads credentials from `path`. Without a password, a setup token is created.
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let stored: Stored = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Stored::default(),
            Err(error) => return Err(error),
        };
        let setup_token = stored.password.is_none().then(secret::<16>);
        let state = State { stored, setup_token, ..State::default() };
        Ok(Self { path, local_token: secret::<32>(), state: Mutex::new(state) })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn local_token(&self) -> &str {
        &self.local_token
    }

    /// Present until the first password is set.
    pub fn setup_token(&self) -> Option<String> {
        self.state().setup_token.clone()
    }

    fn save(&self, state: &State) -> Result<(), AuthError> {
        let bytes =
            serde_json::to_vec_pretty(&state.stored).map_err(|e| AuthError::Storage(e.to_string()))?;
        tipiti_platform::files::write_private(&self.path, &bytes)
            .map_err(|e| AuthError::Storage(e.to_string()))
    }

    fn check_lock(state: &State, client: IpAddr) -> Result<(), AuthError> {
        match state.attempts.get(&household(client)) {
            Some(a) if a.failures >= FREE_ATTEMPTS && a.retry_at > Instant::now() => {
                Err(AuthError::Locked(a.retry_at.duration_since(Instant::now()).as_secs() + 1))
            }
            _ => Ok(()),
        }
    }

    fn note_failure(state: &mut State, client: IpAddr) {
        let client = household(client);
        if state.attempts.len() >= MAX_TRACKED && !state.attempts.contains_key(&client) {
            let now = Instant::now();
            state.attempts.retain(|_, a| a.retry_at > now);
            // Forgetting everyone would free those who are locked out now.
            if state.attempts.len() >= MAX_TRACKED
                && let Some(first) = state.attempts.iter().min_by_key(|(_, a)| a.retry_at).map(|(ip, _)| *ip)
            {
                state.attempts.remove(&first);
            }
        }
        let attempts =
            state.attempts.entry(client).or_insert(Attempts { failures: 0, retry_at: Instant::now() });
        attempts.failures = attempts.failures.saturating_add(1);
        let over = attempts.failures.saturating_sub(FREE_ATTEMPTS).min(16);
        attempts.retry_at = Instant::now() + Duration::from_secs(1 << over).min(MAX_LOCKOUT);
    }

    /// Slow by design; run it outside the async threads.
    pub fn login(&self, client: IpAddr, password: &str, lifetime: Duration) -> Result<NewSession, AuthError> {
        let stored = {
            let mut state = self.state();
            Self::check_lock(&state, client)?;
            // Counted before the slow part, so parallel guesses cannot slip through.
            Self::note_failure(&mut state, client);
            state.stored.password.clone()
        };
        if !stored.is_some_and(|stored| verify_password(password, &stored)) {
            return Err(AuthError::Wrong);
        }
        let mut state = self.state();
        state.attempts.remove(&household(client));
        Ok(Self::start_session(&mut state, lifetime))
    }

    fn start_session(state: &mut State, lifetime: Duration) -> NewSession {
        let now = Instant::now();
        state.sessions.retain(|_, s| s.expires > now);
        if state.sessions.len() >= MAX_SESSIONS {
            let oldest = state.sessions.iter().min_by_key(|(_, s)| s.expires).map(|(key, _)| key.clone());
            oldest.and_then(|key| state.sessions.remove(&key));
        }
        let session = NewSession { cookie: secret::<32>(), csrf: secret::<16>() };
        state
            .sessions
            .insert(sha256(&session.cookie), Session { csrf: session.csrf.clone(), expires: now + lifetime });
        session
    }

    /// Sets the first password.
    pub fn setup(
        &self,
        client: IpAddr,
        token: &str,
        password: &str,
        lifetime: Duration,
    ) -> Result<NewSession, AuthError> {
        {
            let mut state = self.state();
            Self::check_lock(&state, client)?;
            let Some(expected) = &state.setup_token else { return Err(AuthError::AlreadySetUp) };
            if !same(expected, token.trim()) {
                Self::note_failure(&mut state, client);
                return Err(AuthError::Wrong);
            }
        }
        self.set_password(password)?;
        Ok(Self::start_session(&mut self.state(), lifetime))
    }

    /// Replaces the password and ends all sessions.
    pub fn set_password(&self, password: &str) -> Result<(), AuthError> {
        if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&password.len()) {
            return Err(AuthError::Weak);
        }
        let hash = hash_password(password);
        let mut state = self.state();
        let previous = state.stored.password.replace(hash);
        if let Err(error) = self.save(&state) {
            state.stored.password = previous;
            return Err(error);
        }
        state.setup_token = None;
        state.sessions.clear();
        Ok(())
    }

    /// CSRF token of a valid session cookie.
    pub fn session(&self, cookie: &str) -> Option<String> {
        let state = self.state();
        let session = state.sessions.get(&sha256(cookie))?;
        (session.expires > Instant::now()).then(|| session.csrf.clone())
    }

    pub fn logout(&self, cookie: &str) {
        self.state().sessions.remove(&sha256(cookie));
    }

    pub fn is_token(&self, token: &str) -> bool {
        let hash = sha256(token);
        same(&self.local_token, token) || self.state().stored.tokens.iter().any(|t| same(&t.hash, &hash))
    }

    pub fn tokens(&self) -> Vec<ApiToken> {
        let state = self.state();
        let tokens = state.stored.tokens.iter();
        tokens.map(|t| ApiToken { id: t.id.clone(), name: t.name.clone(), created: t.created }).collect()
    }

    /// `None` when there are too many tokens already.
    pub fn create_token(&self, name: &str) -> Result<Option<CreatedToken>, AuthError> {
        let mut state = self.state();
        if state.stored.tokens.len() >= MAX_TOKENS {
            return Ok(None);
        }
        let (id, token) = (secret::<4>(), format!("tpt_{}", secret::<32>()));
        let created = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let name = name.chars().filter(|c| !c.is_control()).take(64).collect();
        state.stored.tokens.push(StoredToken { id: id.clone(), name, created, hash: sha256(&token) });
        if let Err(error) = self.save(&state) {
            state.stored.tokens.pop();
            return Err(error);
        }
        Ok(Some(CreatedToken { id, token }))
    }

    pub fn delete_token(&self, id: &str) -> Result<bool, AuthError> {
        let mut state = self.state();
        let before = state.stored.tokens.len();
        state.stored.tokens.retain(|t| t.id != id);
        let removed = state.stored.tokens.len() != before;
        if removed {
            self.save(&state)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEEK: Duration = Duration::from_secs(7 * 86_400);

    struct TestAuth {
        auth: Auth,
        path: PathBuf,
    }

    impl TestAuth {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("tipiti-auth-{name}-{}.json", std::process::id()));
            let _ = fs::remove_file(&path);
            Self { auth: Auth::open(path.clone()).unwrap(), path }
        }
        fn ready(name: &str) -> Self {
            let test = Self::new(name);
            test.auth.set_password("correct horse").unwrap();
            test
        }
    }

    impl Drop for TestAuth {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn setup_token_works_once() {
        let test = TestAuth::new("setup");
        let token = test.auth.setup_token().unwrap();
        assert_eq!(test.auth.setup(ip(1), "guess", "long enough", WEEK).err(), Some(AuthError::Wrong));
        assert_eq!(test.auth.setup(ip(1), &token, "short", WEEK).err(), Some(AuthError::Weak));
        let session = test.auth.setup(ip(1), &token, "long enough", WEEK).unwrap();
        assert_eq!(test.auth.session(&session.cookie), Some(session.csrf));
        assert_eq!(test.auth.setup(ip(1), &token, "another one", WEEK).err(), Some(AuthError::AlreadySetUp));
        let reopened = Auth::open(test.path.clone()).unwrap();
        assert_eq!(reopened.setup_token(), None);
        assert!(reopened.login(ip(1), "long enough", WEEK).is_ok());
    }

    #[test]
    fn repeated_failures_lock_one_address() {
        let test = TestAuth::ready("lock");
        for _ in 0..FREE_ATTEMPTS {
            assert_eq!(test.auth.login(ip(1), "wrong", WEEK).err(), Some(AuthError::Wrong));
        }
        assert!(matches!(test.auth.login(ip(1), "correct horse", WEEK), Err(AuthError::Locked(1..))));
        assert!(test.auth.login(ip(2), "correct horse", WEEK).is_ok(), "other addresses are unaffected");

        let v6 = |text: &str| text.parse::<IpAddr>().unwrap();
        for n in 0..FREE_ATTEMPTS {
            let _ = test.auth.login(v6(&format!("2001:db8::{n}")), "wrong", WEEK);
        }
        let neighbor = test.auth.login(v6("2001:db8::ffff"), "correct horse", WEEK);
        assert!(matches!(neighbor, Err(AuthError::Locked(1..))), "the same IPv6 network");
        assert!(test.auth.login(v6("2001:db8:0:1::1"), "correct horse", WEEK).is_ok());
    }

    #[test]
    fn a_full_table_keeps_the_longest_lockouts() {
        let mut state = State::default();
        for _ in 0..FREE_ATTEMPTS + 5 {
            Auth::note_failure(&mut state, ip(1));
        }
        for n in 0..MAX_TRACKED as u32 + 100 {
            Auth::note_failure(&mut state, IpAddr::from((0x0a00_0000 + n).to_be_bytes()));
        }
        assert_eq!(state.attempts.len(), MAX_TRACKED);
        assert!(Auth::check_lock(&state, ip(1)).is_err());
    }

    #[test]
    fn password_change_and_logout_end_sessions() {
        let test = TestAuth::ready("sessions");
        let first = test.auth.login(ip(1), "correct horse", WEEK).unwrap();
        let second = test.auth.login(ip(1), "correct horse", WEEK).unwrap();
        test.auth.logout(&first.cookie);
        assert_eq!(test.auth.session(&first.cookie), None);
        assert!(test.auth.session(&second.cookie).is_some());
        test.auth.set_password("battery staple").unwrap();
        assert_eq!(test.auth.session(&second.cookie), None);
        let expired = test.auth.login(ip(1), "battery staple", Duration::ZERO).unwrap();
        assert_eq!(test.auth.session(&expired.cookie), None);
    }

    #[test]
    fn sessions_and_tokens_are_bounded() {
        let test = TestAuth::ready("bounds");
        for _ in 0..MAX_SESSIONS + 5 {
            Auth::start_session(&mut test.auth.state(), WEEK);
        }
        assert_eq!(test.auth.state().sessions.len(), MAX_SESSIONS);
        for _ in 0..MAX_TOKENS {
            assert!(test.auth.create_token("x").unwrap().is_some());
        }
        assert!(test.auth.create_token("x").unwrap().is_none());
    }

    #[test]
    fn tokens_are_stored_hashed_and_can_be_revoked() {
        let test = TestAuth::ready("tokens");
        let created = test.auth.create_token("backup\nscript").unwrap().unwrap();
        assert!(test.auth.is_token(&created.token) && !test.auth.is_token("tpt_0"));
        assert!(test.auth.is_token(test.auth.local_token()));
        assert_eq!(test.auth.tokens()[0].name, "backupscript");
        let file = fs::read_to_string(&test.path).unwrap();
        assert!(!file.contains(&created.token) && !file.contains("correct horse"));
        assert!(
            test.auth.delete_token(&created.id).unwrap() && !test.auth.delete_token(&created.id).unwrap()
        );
        assert!(!test.auth.is_token(&created.token));
    }
}
