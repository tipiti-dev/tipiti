//! Prints the OpenAPI document. `ui/scripts/generate-api.ts` turns it into
//! TypeScript, and CI fails when the committed files differ.

use ampulex_protocol::{API_PREFIX, api::*, config::*, routes::ROUTES};
use serde_json::{Map, Value, json};
use utoipa::ToSchema;

fn add<T: ToSchema>(schemas: &mut Vec<(String, utoipa::openapi::RefOr<utoipa::openapi::Schema>)>) {
    schemas.push((T::name().into_owned(), T::schema()));
    T::schemas(schemas);
}

fn reference(name: &str) -> Value {
    match name.strip_suffix("[]") {
        Some(item) => json!({ "type": "array", "items": reference(item) }),
        None => json!({ "$ref": format!("#/components/schemas/{name}") }),
    }
}

fn main() {
    let mut schemas = Vec::new();
    macro_rules! add_all { ($($t:ty),* $(,)?) => { $(add::<$t>(&mut schemas);)* } }
    add_all!(
        ApiError,
        Info,
        SetupRequest,
        LoginRequest,
        PasswordRequest,
        Session,
        Status,
        Stats,
        QueryPage,
        LogExportStatus,
        LogExportTest,
        LogExportTestResult,
        ConfigDocument,
        RawConfig,
        ConfigText,
        CheckedConfig,
        Applied,
        UpstreamStatus,
        UpstreamTest,
        UpstreamTestResult,
        ListStatus,
        Service,
        CheckRequest,
        CheckResult,
        SeenDevice,
        PolicyInEffect,
        Interface,
        PauseRequest,
        Pauses,
        ProxyStatus,
        PairCode,
        PairRequest,
        PairStatus,
        PairJoin,
        PairJoined,
        PairSync,
        PairUpdate,
        PairKey,
        PairCertified,
        ApiToken,
        NewToken,
        CreatedToken,
        UpdateLists,
        Empty,
        Config,
    );
    let schemas: std::collections::BTreeMap<_, _> =
        schemas.into_iter().map(|(name, schema)| (name, serde_json::to_value(schema).unwrap())).collect();

    let mut paths = Map::new();
    for route in ROUTES {
        for name in [route.request, route.response] {
            let name = name.trim_end_matches("[]");
            assert!(
                name.is_empty() || schemas.contains_key(name),
                "route {} names unknown schema {name:?}",
                route.path
            );
        }
        let mut operation = json!({
            "operationId": format!("{:?}", route.id),
            "summary": route.summary,
            "responses": {
                "200": if route.response.is_empty() {
                    json!({ "description": route.summary })
                } else {
                    json!({ "description": route.summary, "content": { "application/json": { "schema": reference(route.response) } } })
                },
                "default": { "description": "Error", "content": { "application/json": { "schema": reference("ApiError") } } },
            },
        });
        if !route.public {
            operation["security"] = json!([{ "session": [] }, { "token": [] }]);
        }
        if !route.scopes.is_empty() {
            let scopes: Vec<_> = route.scopes.iter().map(|scope| format!("`{scope}`")).collect();
            operation["description"] =
                format!("Also for API tokens with the scope {}.", scopes.join(" or ")).into();
        }
        if !route.request.is_empty() {
            operation["requestBody"] = json!({ "required": true, "content": { "application/json": { "schema": reference(route.request) } } });
        }
        let mut parameters: Vec<Value> = route
            .query
            .iter()
            .map(|name| json!({ "name": name, "in": "query", "schema": { "type": "string" } }))
            .collect();
        if route.path.ends_with("{id}") {
            parameters.push(
                json!({ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }),
            );
        }
        if !parameters.is_empty() {
            operation["parameters"] = parameters.into();
        }
        paths.entry(format!("{API_PREFIX}{}", route.path)).or_insert_with(|| json!({}))
            [route.method.as_str().to_ascii_lowercase()] = operation;
    }
    let document = json!({
        "openapi": "3.1.0",
        "info": { "title": "Ampulex API", "version": env!("CARGO_PKG_VERSION"), "license": { "name": "MIT OR Apache-2.0" } },
        "paths": paths,
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "session": { "type": "apiKey", "in": "cookie", "name": "ampulex_session" },
                "token": { "type": "http", "scheme": "bearer" },
            },
        },
    });
    println!("{}", serde_json::to_string_pretty(&document).unwrap());
}
