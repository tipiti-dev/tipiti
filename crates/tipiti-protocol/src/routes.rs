//! The route table. The server dispatches on [`RouteId`] and the OpenAPI
//! document is generated from the same entries, so the two cannot drift.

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
    /// Schema names; empty when there is no JSON body.
    pub request: &'static str,
    pub response: &'static str,
    pub query: &'static [&'static str],
    pub summary: &'static str,
}

macro_rules! routes {
    ($($id:ident $method:ident $path:literal $access:ident ($request:literal) -> ($response:literal) [$($query:literal),*] $summary:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum RouteId { $($id),* }

        pub const ROUTES: &[Route] = &[$(Route {
            id: RouteId::$id,
            method: Method::$method,
            path: $path,
            public: routes!(@$access),
            request: $request,
            response: $response,
            query: &[$($query),*],
            summary: $summary,
        }),*];
    };
    (@public) => { true };
    (@private) => { false };
}

routes! {
    Info Get "/info" public ("") -> ("Info") [] "Version, capabilities and login state";
    Setup Post "/setup" public ("SetupRequest") -> ("Session") [] "Set the first password with the one-time token";
    Login Post "/login" public ("LoginRequest") -> ("Session") [] "Start a session";
    Session Get "/session" private ("") -> ("Session") [] "CSRF token of the current session";
    Logout Post "/logout" private ("") -> ("Empty") [] "End the session";
    Password Post "/password" private ("PasswordRequest") -> ("Session") [] "Change the password and end other sessions";
    Status Get "/status" private ("") -> ("Status") [] "Counters, listeners, limits and warnings";
    Stats Get "/stats" private ("") -> ("Stats") ["minutes"] "Time series and top names";
    Events Get "/events" private ("") -> ("") ["only"] "Server-sent events: `query` and `status`, or one of them with `only`";
    Queries Get "/queries" private ("") -> ("QueryPage") ["limit", "before", "search", "client", "outcome"] "Query log, newest first";
    ClearQueries Delete "/queries" private ("") -> ("Empty") [] "Delete the query log";
    GetConfig Get "/config" private ("") -> ("ConfigDocument") [] "Whole configuration";
    PutConfig Put "/config" private ("ConfigDocument") -> ("Applied") [] "Validate, apply and save the configuration";
    GetRawConfig Get "/config/raw" private ("") -> ("RawConfig") [] "Configuration file as text";
    PutRawConfig Put "/config/raw" private ("RawConfig") -> ("Applied") [] "Validate, apply and save the configuration file";
    ReloadConfig Post "/config/reload" private ("") -> ("Applied") [] "Read the configuration file again";
    Upstreams Get "/upstreams" private ("") -> ("UpstreamStatus[]") [] "Health of every upstream";
    TestUpstream Post "/upstreams/test" private ("UpstreamTest") -> ("UpstreamTestResult") [] "Send one query to an upstream";
    Lists Get "/lists" private ("") -> ("ListStatus[]") [] "Lists with size, age and errors";
    UpdateLists Post "/lists/update" private ("UpdateLists") -> ("Empty") [] "Download lists now";
    Check Post "/check" private ("CheckRequest") -> ("CheckResult") [] "Explain what happens to a domain";
    Devices Get "/devices" private ("") -> ("SeenDevice[]") [] "Clients seen recently";
    Interfaces Get "/interfaces" private ("") -> ("Interface[]") [] "Network interfaces that listeners can use";
    Pause Post "/pause" private ("PauseRequest") -> ("Empty") [] "Pause or resume blocking";
    FlushCache Post "/cache/flush" private ("") -> ("Empty") [] "Empty the DNS cache";
    Proxy Get "/proxy" private ("") -> ("ProxyStatus") [] "Proxy process, CA and passthrough pairs";
    ProxyCa Get "/proxy/ca" private ("") -> ("") [] "Root certificate in PEM format";
    RotateCa Post "/proxy/ca/rotate" private ("") -> ("Empty") [] "Replace the CA; devices must enroll again";
    ClearPassthrough Delete "/proxy/passthrough" private ("") -> ("Empty") [] "Try to inspect all hosts again";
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
    fn only_login_routes_are_public() {
        let public: Vec<_> = ROUTES.iter().filter(|r| r.public).map(|r| r.path).collect();
        assert_eq!(public, ["/info", "/setup", "/login"]);
    }
}
