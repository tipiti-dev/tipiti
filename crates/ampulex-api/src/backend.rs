use ampulex_protocol::{
    api::*,
    config::{ConfigIssue, Profile},
};
use std::{future::Future, net::SocketAddr, sync::Arc};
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
    /// Counters and gauges in the text format of Prometheus.
    fn metrics(&self) -> String;
    fn stats(&self, minutes: u32) -> impl Future<Output = Stats> + Send;
    /// New log entries, as they happen.
    fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>>;
    fn queries(&self, filter: QueryFilter) -> impl Future<Output = QueryPage> + Send;
    fn clear_queries(&self) -> impl Future<Output = ApiResult<()>> + Send;

    fn log_export(&self) -> LogExportStatus;
    fn test_log_export(
        &self,
        test: LogExportTest,
    ) -> impl Future<Output = ApiResult<LogExportTestResult>> + Send;

    fn config(&self) -> ConfigDocument;
    fn raw_config(&self) -> RawConfig;
    fn put_config(&self, document: ConfigDocument) -> impl Future<Output = ApiResult<Applied>> + Send;
    fn put_raw_config(&self, raw: RawConfig) -> impl Future<Output = ApiResult<Applied>> + Send;
    fn check_config(&self, text: ConfigText) -> impl Future<Output = ApiResult<CheckedConfig>> + Send;
    fn reload_config(&self) -> impl Future<Output = ApiResult<Applied>> + Send;

    fn upstreams(&self) -> Vec<UpstreamStatus>;
    fn test_upstream(&self, test: UpstreamTest) -> impl Future<Output = UpstreamTestResult> + Send;
    fn lists(&self) -> Vec<ListStatus>;
    fn update_lists(&self, id: Option<String>) -> ApiResult<()>;
    fn services(&self) -> Vec<Service>;
    fn check(&self, request: CheckRequest) -> ApiResult<CheckResult>;
    fn devices(&self) -> Vec<SeenDevice>;
    fn interfaces(&self) -> ApiResult<Vec<Interface>>;
    fn schedules(&self) -> Vec<PolicyInEffect>;
    fn pauses(&self) -> Pauses;
    fn pause(&self, request: PauseRequest) -> ApiResult<()>;
    fn flush_cache(&self);

    fn pair_status(&self) -> PairStatus;
    /// `host` is how the browser reached the panel, which others can perhaps, too.
    fn pair_code(&self, host: Option<SocketAddr>) -> impl Future<Output = ApiResult<PairCode>> + Send;
    fn join_pair(&self, request: PairRequest) -> impl Future<Output = ApiResult<PairStatus>> + Send;
    fn leave_pair(&self) -> impl Future<Output = ApiResult<()>> + Send;
    fn accept_pair(&self, join: PairJoin) -> impl Future<Output = ApiResult<PairJoined>> + Send;
    fn sync_pair(&self, sync: PairSync) -> PairUpdate;
    fn certify_pair(&self, key: PairKey) -> impl Future<Output = ApiResult<PairCertified>> + Send;
    fn share_pair_ca(&self) -> impl Future<Output = ApiResult<()>> + Send;

    fn proxy(&self) -> ProxyStatus;
    /// Root certificate in PEM format.
    fn proxy_ca(&self) -> ApiResult<String>;
    fn rotate_ca(&self) -> impl Future<Output = ApiResult<()>> + Send;
    fn clear_passthrough(&self);
}
