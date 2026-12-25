use std::{future::Future, sync::Arc};
use tipiti_protocol::{
    api::*,
    config::{ConfigIssue, Profile},
};
use tokio::sync::broadcast;

/// An error with its HTTP status.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiFailure {
    pub status: u16,
    pub body: ApiError,
}

pub type ApiResult<T> = Result<T, ApiFailure>;

impl ApiFailure {
    pub fn new(status: u16, error: impl Into<String>) -> Self {
        Self { status, body: ApiError { error: error.into(), issues: Vec::new() } }
    }

    pub fn invalid_config(issues: Vec<ConfigIssue>) -> Self {
        let error = match issues.as_slice() {
            [only] => format!("{}: {}", only.path, only.message),
            many => format!("{} settings are invalid", many.len()),
        };
        Self { status: 422, body: ApiError { error, issues } }
    }
}

/// Filters of the query log.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct QueryFilter {
    pub limit: usize,
    pub before: Option<u64>,
    /// Part of a domain, in lowercase.
    pub search: String,
    /// Client address or device name.
    pub client: String,
    pub outcome: Option<Outcome>,
}

/// What the daemon provides to the API.
pub trait Backend: Send + Sync + 'static {
    fn name(&self) -> String;
    fn capabilities(&self) -> Capabilities;
    fn apply_profile(&self, profile: Profile) -> impl Future<Output = ApiResult<()>> + Send;

    fn status(&self) -> Status;
    fn stats(&self, minutes: u32) -> impl Future<Output = Stats> + Send;
    /// New log entries, as they happen.
    fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>>;
    fn queries(&self, filter: QueryFilter) -> impl Future<Output = QueryPage> + Send;
    fn clear_queries(&self) -> impl Future<Output = ApiResult<()>> + Send;

    fn config(&self) -> ConfigDocument;
    fn raw_config(&self) -> RawConfig;
    fn put_config(&self, document: ConfigDocument) -> impl Future<Output = ApiResult<Applied>> + Send;
    fn put_raw_config(&self, raw: RawConfig) -> impl Future<Output = ApiResult<Applied>> + Send;
    fn reload_config(&self) -> impl Future<Output = ApiResult<Applied>> + Send;

    fn upstreams(&self) -> Vec<UpstreamStatus>;
    fn test_upstream(&self, test: UpstreamTest) -> impl Future<Output = UpstreamTestResult> + Send;
    fn lists(&self) -> Vec<ListStatus>;
    fn update_lists(&self, id: Option<String>) -> ApiResult<()>;
    fn check(&self, request: CheckRequest) -> ApiResult<CheckResult>;
    fn devices(&self) -> Vec<SeenDevice>;
    fn interfaces(&self) -> ApiResult<Vec<Interface>>;
    fn pause(&self, seconds: u64);
    fn flush_cache(&self);

    fn proxy(&self) -> impl Future<Output = ProxyStatus> + Send;
    /// Root certificate in PEM format.
    fn proxy_ca(&self) -> ApiResult<String>;
    fn rotate_ca(&self) -> impl Future<Output = ApiResult<()>> + Send;
    fn clear_passthrough(&self) -> impl Future<Output = ApiResult<()>> + Send;
}
