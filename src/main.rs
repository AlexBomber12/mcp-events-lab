mod auth;
#[cfg(test)]
mod checks;
mod hook;
mod tasks;
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::IntoResponse,
    routing::get,
};
use base64::prelude::*;
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use rmcp::{
    RoleServer, ServerHandler,
    model::*,
    service::RequestContext,
    transport::{StreamableHttpService, streamable_http_server::StreamableHttpServerConfig},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value as V, json};
use std::{env, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tasks::*;
use tracing::info;
use uuid::Uuid;
type Ctx = RequestContext<RoleServer>;
fn id() -> String {
    Uuid::new_v4().to_string()
}
fn now() -> i64 {
    #[cfg(test)]
    if env::var_os("LAB_TEST_RECEIVER").is_some()
        && let Ok(t) = std::fs::read_to_string("clock")
    {
        return t.trim().parse().unwrap();
    }
    jiff::Timestamp::now().as_millisecond()
}
fn iso(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms).unwrap().to_string()
}
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    SystemRandom::new().fill(&mut b).unwrap();
    b
}
fn hash(data: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, data))
}
fn identifier(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn field<'a>(v: &'a V, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| identifier(s))
        .context("invalid field")
}
fn keys(v: &V, allowed: &[&str]) -> Result<()> {
    ensure!(
        v.as_object()
            .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
    );
    Ok(())
}
#[derive(Clone)]
struct Lab {
    path: Arc<String>,
    owner: Arc<String>,
    key: [u8; 32],
    subscriptions: Arc<tokio::sync::Mutex<()>>,
}
impl Lab {
    async fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection, &str) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let lab = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = Connection::open(lab.path.as_str())?;
            c.busy_timeout(Duration::from_millis(750))?;
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let result = f(&tx, &lab.owner)?;
            tx.commit()?;
            Ok(result)
        })
        .await?
    }
}
fn invalid() -> ErrorData {
    ErrorData::invalid_params("Invalid, conflicting, stale or inaccessible request", None)
}
impl ServerHandler for Lab {
    fn get_info(&self) -> ServerConfig {
        let mut caps = ServerCapabilities::builder().enable_tools().build();
        caps.extra.insert("events".into(), json!({}));
        ServerConfig::new(caps)
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: Ctx,
    ) -> Result<ListToolsResult, ErrorData> {
        info!("tools/list");
        Ok(serde_json::from_value(json!({"tools":catalog()})).unwrap())
    }
    async fn call_tool(
        &self,
        r: CallToolRequestParams,
        _: Ctx,
    ) -> Result<CallToolResponse, ErrorData> {
        let action = match r.name.as_ref() {
            "create_test_task" => "create",
            "provide_information" => "answer",
            "get_test_task" => "read",
            _ => return Err(invalid()),
        };
        let args = V::Object(r.arguments.unwrap_or_default());
        let value = self
            .db(move |c, o| tool(c, o, &r.name, args))
            .await
            .map_err(|_| invalid())?;
        info!(action,task_id=?value["task_id"],state=?value["state"],"tool committed");
        Ok(CallToolResponse::Complete(CallToolResult::structured(
            value,
        )))
    }
    async fn on_custom_request(&self, r: CustomRequest, _: Ctx) -> Result<CustomResult, ErrorData> {
        let p = r.params.unwrap_or(json!({}));
        match r.method.as_str() {
            "events/list" if p["cursor"].is_null() => {
                info!("events/list");
                Ok(CustomResult(json!({"events":events()})))
            }
            "events/subscribe" | "events/unsubscribe" => {
                let add = r.method == "events/subscribe";
                info!(method=%r.method,"subscription request");
                let _guard = self.subscriptions.lock().await;
                self.subscription(p, add)
                    .await
                    .map(CustomResult)
                    .map_err(|e| {
                        if let Some(reason) = e.downcast_ref::<hook::Callback>() {
                            tracing::warn!(reason = reason.0, "verification failed");
                            ErrorData::new(
                                ErrorCode(-32015),
                                "CallbackEndpointError",
                                Some(json!({"reason":reason.0})),
                            )
                        } else {
                            invalid()
                        }
                    })
            }
            "events/list" => Err(invalid()),
            _ => Err(ErrorData::new(ErrorCode(-32601), "Unknown method", None)),
        }
    }
}
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::*;
        let mut term = signal(SignalKind::terminate()).unwrap();
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.unwrap();
}
#[tokio::main]
async fn main() {
    if run().await.is_err() {
        eprintln!("Startup or service failure. Check configuration and database.");
        std::process::exit(1)
    }
}
async fn run() -> Result<()> {
    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer().json().with_filter(
                tracing_subscriber::filter::Targets::new()
                    .with_target("mcp_events_lab", tracing::Level::INFO),
            ),
        )
        .init();
    let auth = Arc::new(auth::Auth::load()?);
    #[cfg(test)]
    let cmd = env::var("LAB_TEST_COMMAND").unwrap_or_default();
    #[cfg(not(test))]
    let cmd = env::args().skip(1).collect::<Vec<_>>().join(" ");
    let offline = !cmd.is_empty();
    let key = BASE64_STANDARD
        .decode(env::var("LAB_KEY")?)?
        .try_into()
        .ok()
        .context("key")?;
    let mut lab = Lab {
        path: Arc::new(env::var("LAB_DB")?),
        owner: Arc::default(),
        key,
        subscriptions: Default::default(),
    };
    let check = lab.clone();
    let config = auth.clone();
    lab.owner = Arc::new(
        lab.db(move |c, _| {
            c.execute_batch(include_str!("schema.sql"))?;
            let mut q = c.prepare("SELECT id,box FROM subs")?;
            let mut rows = q.query([])?;
            while let Some(row) = rows.next()? {
                check.open(&row.get::<_, String>(0)?, row.get(1)?)?;
            }
            config.owner(c, &cmd)
        })
        .await?,
    );
    if offline {
        return Ok(());
    }
    let service: StreamableHttpService<
        _,
        rmcp::transport::streamable_http_server::session::local::LocalSessionManager,
    > = StreamableHttpService::new(
        {
            let l = lab.clone();
            move || Ok(l.clone())
        },
        Default::default(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_max_request_body_bytes(16384)
            .with_allowed_hosts(["localhost", "127.0.0.1", "mcp-events.alexbomber.com"]),
    );

    let slots = Arc::new(tokio::sync::Semaphore::new(16));
    let ready = lab.clone();
    let identity = lab.clone();
    let app = Router::new()
        .route_service("/mcp", service)
        .route_layer(middleware::from_fn(move |mut req: Request, next: Next| {
            let permit = slots.clone().try_acquire_owned();
            let auth = auth.clone();
            let identity = identity.clone();
            async move {
                if req.headers().contains_key("origin") {
                    return StatusCode::FORBIDDEN.into_response();
                }

                let Ok(_permit) = permit else {
                    return StatusCode::TOO_MANY_REQUESTS.into_response();
                };
                if let Err(status) = auth.check(req.headers(), &identity).await {
                    return status.into_response();
                }
                for h in [
                    "authorization",
                    "cf-access-jwt-assertion",
                    "cookie",
                    "cf-access-authenticated-user-email",
                ] {
                    req.headers_mut().remove(h);
                }
                let request_id = id();
                info!(request_id, "MCP request");
                next.run(req).await
            }
        }))
        .route("/health", get(|| async { "ok" }))
        .route(
            "/ready",
            get(move || async move {
                if ready
                    .db(|c, _| {
                        Ok(c.query_row("SELECT 1 FROM tasks LIMIT 1", [], |_| Ok(()))
                            .optional()?)
                    })
                    .await
                    .is_ok()
                {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        );
    let listener =
        tokio::net::TcpListener::bind(env::var("LAB_BIND").unwrap_or("127.0.0.1:8080".into()))
            .await?;
    #[cfg(test)]
    std::fs::write("port", listener.local_addr()?.port().to_string())?;
    let (stop, mut done) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(async move {
        loop {
            if lab.db(schedule).await.is_err() {
                tracing::warn!("scheduler transaction failed")
            }
            if lab.deliver().await.is_err() {
                tracing::warn!("delivery transaction failed")
            }
            tokio::select! {_=done.changed()=>break,_=tokio::time::sleep(Duration::from_millis(250))=>{}}
        }
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    stop.send(true)?;
    worker.await?;
    Ok(())
}
