//! The route table. The server dispatches on [`RouteId`] and the OpenAPI
//! document is generated from the same entries, so the two cannot drift.

use crate::api::TokenScope;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

impl Method {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub id: RouteId,
    pub method: Method,
    /// Path below [`crate::API_PREFIX`]. At most one `{id}`, always last.
    pub path: &'static str,
    /// Reachable without a session.
    pub public: bool,
    /// Limited API tokens that reach it, besides sessions and `full` tokens.
    pub scopes: &'static [TokenScope],
    /// Schema names; empty when there is no JSON body.
    pub request: &'static str,
    pub response: &'static str,
    pub query: &'static [&'static str],
    pub summary: &'static str,
}

macro_rules! routes {
    ($($id:ident $method:ident $path:literal $access:ident $([$($scope:ident),+])? ($request:literal) -> ($response:literal) [$($query:literal),*] $summary:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum RouteId { $($id),* }

        pub const ROUTES: &[Route] = &[$(Route {
            id: RouteId::$id,
            method: Method::$method,
            path: $path,
            public: routes!(@$access),
            scopes: &[$($(TokenScope::$scope),+)?],
            request: $request,
            response: $response,
            query: &[$($query),*],
            summary: $summary,
        }),*];
    };
    (@public) => { true };
    (@private) => { false };
}

impl Route {
    /// Whether a token with this scope may use the route.
    pub fn admits(&self, scope: TokenScope) -> bool {
        self.public || scope == TokenScope::Full || self.scopes.contains(&scope)
    }
}

// `private` is for sessions and `full` tokens, `private [Metrics]` also for
// tokens with that scope.
routes! {
    Info Get "/info" public ("") -> ("Info") [] "Version, capabilities and login state";
    Setup Post "/setup" public ("SetupRequest") -> ("Session") [] "Set the first password with the one-time token";
    Login Post "/login" public ("LoginRequest") -> ("Session") [] "Start a session";
    Session Get "/session" private ("") -> ("Session") [] "CSRF token of the current session";
    Logout Post "/logout" private ("") -> ("Empty") [] "End the session";
    Password Post "/password" private ("PasswordRequest") -> ("Session") [] "Change the password and end other sessions";
    Status Get "/status" private ("") -> ("Status") [] "Counters, listeners, limits and warnings";
    Metrics Get "/metrics" private [Metrics] ("") -> ("") [] "Counters and gauges in the text format of Prometheus";
    Stats Get "/stats" private ("") -> ("Stats") ["minutes"] "Time series and top names";
    Events Get "/events" private [Log] ("") -> ("") ["only"] "Server-sent events: `query` and `status`, or one of them with `only`. A token with the scope `log` needs `only=query`";
    Queries Get "/queries" private [Log] ("") -> ("QueryPage") ["limit", "before", "search", "client", "outcome"] "Query log, newest first";
    ClearQueries Delete "/queries" private ("") -> ("Empty") [] "Delete the query log";
    LogExport Get "/log/export" private ("") -> ("LogExportStatus") [] "How sending the query log to a log server goes";
    TestLogExport Post "/log/export/test" private ("LogExportTest") -> ("LogExportTestResult") [] "Send a made-up entry to a log server";
    GetConfig Get "/config" private ("") -> ("ConfigDocument") [] "Whole configuration";
    PutConfig Put "/config" private ("ConfigDocument") -> ("Applied") [] "Validate, apply and save the configuration";
    GetRawConfig Get "/config/raw" private ("") -> ("RawConfig") [] "Configuration file as text";
    PutRawConfig Put "/config/raw" private ("RawConfig") -> ("Applied") [] "Validate, apply and save the configuration file";
    CheckConfig Post "/config/check" private ("ConfigText") -> ("CheckedConfig") [] "Validate a configuration file without using it";
    ReloadConfig Post "/config/reload" private ("") -> ("Applied") [] "Read the configuration file again";
    Upstreams Get "/upstreams" private ("") -> ("UpstreamStatus[]") [] "Health of every upstream";
    TestUpstream Post "/upstreams/test" private ("UpstreamTest") -> ("UpstreamTestResult") [] "Send one query to an upstream";
    Lists Get "/lists" private ("") -> ("ListStatus[]") [] "Lists with size, age and errors";
    UpdateLists Post "/lists/update" private ("UpdateLists") -> ("Empty") [] "Download lists now";
    Services Get "/services" private ("") -> ("Service[]") [] "Well-known services that a policy can block";
    Check Post "/check" private ("CheckRequest") -> ("CheckResult") [] "Explain what happens to a domain";
    Devices Get "/devices" private ("") -> ("SeenDevice[]") [] "Clients seen recently";
    Schedules Get "/schedules" private ("") -> ("PolicyInEffect[]") [] "Policies with a schedule and the ones that count in their place now";
    Interfaces Get "/interfaces" private ("") -> ("Interface[]") [] "Network interfaces that listeners can use";
    Pauses Get "/pause" private ("") -> ("Pauses") [] "How long blocking is still paused";
    Pause Post "/pause" private ("PauseRequest") -> ("Empty") [] "Pause or resume blocking, for the network or one device";
    FlushCache Post "/cache/flush" private ("") -> ("Empty") [] "Empty the DNS cache";
    Proxy Get "/proxy" private ("") -> ("ProxyStatus") [] "Proxy process, CA and passthrough pairs";
    ProxyCa Get "/proxy/ca" private ("") -> ("") [] "Root certificate in PEM format";
    RotateCa Post "/proxy/ca/rotate" private ("") -> ("Empty") [] "Replace the CA; devices must enroll again";
    ClearPassthrough Delete "/proxy/passthrough" private ("") -> ("Empty") [] "Try to inspect all hosts again";
    Pair Get "/pair" private ("") -> ("PairStatus") [] "The instance that works together with this one";
    PairCode Post "/pair/code" private ("") -> ("PairCode") [] "Let another instance take its settings from this one";
    JoinPair Post "/pair" private ("PairRequest") -> ("PairStatus") [] "Take the settings of the instance that made the code";
    LeavePair Delete "/pair" private [Pair] ("") -> ("Empty") [] "End the pairing; both keep the settings that they have";
    AcceptPair Post "/pair/join" public ("PairJoin") -> ("PairJoined") [] "For the second instance: use the code";
    SyncPair Post "/pair/sync" private [Pair] ("PairSync") -> ("PairUpdate") [] "For the second instance: shared settings and pauses";
    CertifyPair Post "/pair/certify" private [Pair] ("PairKey") -> ("PairCertified") [] "For the second instance: a certificate for its proxy";
    SharePairCa Post "/pair/ca" private ("") -> ("Empty") [] "On the second instance: use the CA of the first";
    Tokens Get "/tokens" private ("") -> ("ApiToken[]") [] "API tokens";
    CreateToken Post "/tokens" private ("NewToken") -> ("CreatedToken") [] "Create an API token";
    DeleteToken Delete "/tokens/{id}" private ("") -> ("Empty") [] "Revoke an API token";
}

/// Result of matching a request path.
#[derive(Debug, PartialEq, Eq)]
pub enum Match<'a> {
    Route(&'static Route, Option<&'a str>),
    MethodNotAllowed,
    NotFound,
}

/// Finds the route for a method and a path below the API prefix.
pub fn find<'a>(method: &str, path: &'a str) -> Match<'a> {
    let mut path_exists = false;
    for route in ROUTES {
        let parameter = match route.path.strip_suffix("{id}") {
            Some(prefix) => match path.strip_prefix(prefix) {
                Some(id) if !id.is_empty() && !id.contains('/') => Some(id),
                _ => continue,
            },
            None if route.path == path => None,
            None => continue,
        };
        if route.method.as_str() == method {
            return Match::Route(route, parameter);
        }
        path_exists = true;
    }
    if path_exists { Match::MethodNotAllowed } else { Match::NotFound }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_routes_parameters_and_wrong_methods() {
        assert!(matches!(find("GET", "/config"), Match::Route(r, None) if r.id == RouteId::GetConfig));
        assert!(
            matches!(find("DELETE", "/tokens/ab12"), Match::Route(r, Some("ab12")) if r.id == RouteId::DeleteToken)
        );
        assert_eq!(find("PATCH", "/config"), Match::MethodNotAllowed);
        assert_eq!(find("DELETE", "/tokens/"), Match::NotFound);
        assert_eq!(find("DELETE", "/tokens/a/b"), Match::NotFound);
        assert_eq!(find("GET", "/nothing"), Match::NotFound);
    }

    #[test]
    fn only_routes_with_a_proof_of_their_own_are_public() {
        let public: Vec<_> = ROUTES.iter().filter(|r| r.public).map(|r| r.path).collect();
        assert_eq!(public, ["/info", "/setup", "/login", "/pair/join"]);
    }

    #[test]
    fn limited_tokens_reach_only_their_private_routes() {
        let private = || ROUTES.iter().filter(|route| !route.public);
        let admitted = |scope| private().filter(|r| r.admits(scope)).map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(admitted(TokenScope::Metrics), [RouteId::Metrics]);
        assert_eq!(admitted(TokenScope::Log), [RouteId::Events, RouteId::Queries]);
        assert_eq!(admitted(TokenScope::Pair), [RouteId::LeavePair, RouteId::SyncPair, RouteId::CertifyPair]);
        assert!(private().all(|route| route.admits(TokenScope::Full)), "a full token reaches every route");
    }
}
