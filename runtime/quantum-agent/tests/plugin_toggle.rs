//! `POST /_decepticon/bundles/{name}/{enable,disable}`, matching Python `server/plugins_api.py`.

mod bundle_server;

use std::{
    fs,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use axum::{Router, http::header, routing::post};
use bundle_server::serve;
use decepticon_quantum_runtime::{
    operator_api::BundleRuntime,
    runtime_bundles::{PLUGIN_GRAPH_IDS, STANDARD_GRAPH_IDS},
};
use quantum_agent_api::state::default_assistant_id;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const ADMITTED: BundleRuntime = BundleRuntime {
    admitted_openshell: true,
    step_limit: 2000,
};

async fn toggle(client: &Client, base: &str, bundle: &str, action: &str) -> (StatusCode, Value) {
    let response = client
        .post(format!("{base}/_decepticon/bundles/{bundle}/{action}"))
        .send()
        .await
        .unwrap();
    (response.status(), response.json().await.unwrap())
}

/// `[standard, plugins]` as the inventory reports them.
async fn enabled(client: &Client, base: &str) -> [bool; 2] {
    let inventory: Value = client
        .get(format!("{base}/_decepticon/bundles"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inventory["toggle_supported"], true, "{inventory}");
    [0, 1].map(|index| inventory["bundles"][index]["enabled"].as_bool().unwrap())
}

async fn assistant_graphs(client: &Client, base: &str) -> Vec<String> {
    let rows: Vec<Value> = client
        .post(format!("{base}/assistants/search"))
        .json(&json!({"limit": 100}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    rows.iter()
        .map(|row| row["graph_id"].as_str().unwrap().to_owned())
        .collect()
}

async fn run_status(client: &Client, base: &str, graph: &str) -> StatusCode {
    client
        .post(format!("{base}/runs/wait"))
        .json(&json!({"assistant_id": graph, "input": {"count": 0}}))
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn enable_then_disable_changes_what_the_live_api_serves() {
    let server = serve(STANDARD_GRAPH_IDS, ADMITTED, None).await;
    let client = Client::new();
    let base = &server.base;
    assert_eq!(enabled(&client, base).await, [true, false]);
    assert!(!run_status(&client, base, "vulnresearch").await.is_success());

    assert_eq!(
        toggle(&client, base, "plugins", "enable").await,
        (
            StatusCode::OK,
            json!({"bundle": "plugins", "enabled": true, "graphs": PLUGIN_GRAPH_IDS, "skipped": []})
        )
    );
    assert_eq!(enabled(&client, base).await, [true, true]);
    let served = assistant_graphs(&client, base).await;
    assert!(
        PLUGIN_GRAPH_IDS
            .iter()
            .all(|id| served.contains(&(*id).into()))
    );
    assert!(run_status(&client, base, "vulnresearch").await.is_success());

    assert_eq!(
        toggle(&client, base, "plugins", "enable").await.1,
        json!({"bundle": "plugins", "enabled": true, "graphs": [], "skipped": PLUGIN_GRAPH_IDS})
    );

    assert_eq!(
        toggle(&client, base, "plugins", "disable").await,
        (
            StatusCode::OK,
            json!({"bundle": "plugins", "enabled": false, "graphs": PLUGIN_GRAPH_IDS, "skipped": []})
        )
    );
    assert_eq!(enabled(&client, base).await, [true, false]);
    let served = assistant_graphs(&client, base).await;
    assert_eq!(served.len(), STANDARD_GRAPH_IDS.len());
    assert!(
        !PLUGIN_GRAPH_IDS
            .iter()
            .any(|id| served.contains(&(*id).into()))
    );
    assert!(!run_status(&client, base, "vulnresearch").await.is_success());
    assert!(run_status(&client, base, "recon").await.is_success());

    assert_eq!(
        toggle(&client, base, "plugins", "disable").await.1,
        json!({"bundle": "plugins", "enabled": false, "graphs": [], "skipped": PLUGIN_GRAPH_IDS})
    );
    assert!(
        toggle(&client, base, "plugins", "enable")
            .await
            .0
            .is_success()
    );
    assert_eq!(enabled(&client, base).await, [true, true]);
}

#[tokio::test]
async fn partly_enabled_bundle_reports_the_graphs_it_skipped() {
    let server = serve(&["vulnresearch"], ADMITTED, None).await;
    let client = Client::new();
    assert_eq!(enabled(&client, &server.base).await, [false, false]);
    let (_, body) = toggle(&client, &server.base, "plugins", "enable").await;
    assert_eq!(body["skipped"], json!(["vulnresearch"]));
    assert_eq!(body["graphs"], json!(PLUGIN_GRAPH_IDS[1..]));

    // A plugins-only startup can bring the standard bundle back.
    let (status, body) = toggle(&client, &server.base, "standard", "enable").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["graphs"], json!(STANDARD_GRAPH_IDS));
    assert_eq!(enabled(&client, &server.base).await, [true, true]);
}

#[tokio::test]
async fn refused_toggles_explain_why_and_change_nothing() {
    let server = serve(STANDARD_GRAPH_IDS, BundleRuntime::default(), None).await;
    let client = Client::new();
    for (bundle, action, status, detail) in [
        ("standard", "disable", 400, "cannot be disabled"),
        ("nope", "enable", 404, "unknown bundle: 'nope'"),
        ("nope", "disable", 404, "unknown bundle: 'nope'"),
        ("plugins", "enable", 409, "DECEPTICON_OPENSHELL_ENDPOINT"),
    ] {
        let (actual, body) = toggle(&client, &server.base, bundle, action).await;
        assert_eq!(actual.as_u16(), status, "{action} {bundle}: {body}");
        assert!(
            body["detail"].as_str().unwrap().contains(detail),
            "{action} {bundle}: {body}"
        );
        assert_eq!(enabled(&client, &server.base).await, [true, false]);
    }
}

#[tokio::test]
async fn one_broken_graph_leaves_the_whole_bundle_off() {
    let server = serve(STANDARD_GRAPH_IDS, ADMITTED, Some("exploiter")).await;
    let client = Client::new();
    let (status, body) = toggle(&client, &server.base, "plugins", "enable").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        body["detail"].as_str().unwrap().contains("exploiter"),
        "{body}"
    );
    let served = assistant_graphs(&client, &server.base).await;
    assert_eq!(served.len(), STANDARD_GRAPH_IDS.len());
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An OpenShell gateway that only answers the startup health request.
async fn healthy_gateway() -> String {
    // One gRPC message: uncompressed, two bytes long, `status = HEALTHY`.
    const HEALTHY: [u8; 7] = [0, 0, 0, 0, 2, 8, 1];
    let routes = Router::new().route(
        "/openshell.v1.OpenShell/Health",
        post(|| async {
            (
                [
                    (header::CONTENT_TYPE, "application/grpc"),
                    (header::HeaderName::from_static("grpc-status"), "0"),
                ],
                HEALTHY.to_vec(),
            )
        }),
    );
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let address = format!("127.0.0.1:{port}");
    let bind = address.parse().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_routes(tonic::service::Routes::from(routes))
            .serve(bind)
            .await
            .unwrap();
    });
    address
}

async fn start_server(
    temp: &std::path::Path,
    client: &Client,
    openshell: Option<&str>,
) -> (Server, String) {
    let key_file = temp.join("model-key");
    let stderr = temp.join("server-stderr");
    fs::write(&key_file, "test-only-key\n").unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_server"));
    command.args(["--host", "127.0.0.1", "--port", &port.to_string()]);
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| {
            name.starts_with("DECEPTICON_")
                || name.starts_with("QUANTUM_AGENT_")
                || name.starts_with("LANGGRAPH_")
                || matches!(name, "DATABASE_URI" | "POSTGRES_URI" | "PORT")
        }) {
            command.env_remove(name);
        }
    }
    if let Some(endpoint) = openshell {
        command.env("DECEPTICON_OPENSHELL_ENDPOINT", endpoint);
    }
    let child = command
        .env("DECEPTICON_QUANTUM_MODEL_BASE_URL", "http://127.0.0.1:9/v1")
        .env("DECEPTICON_QUANTUM_MODEL_KEY_FILE", &key_file)
        .env("DECEPTICON_QUANTUM_PLANNING_ROOT", temp)
        .env("DECEPTICON_FORCED_MODEL", "test-only-model")
        .env("DECEPTICON_PLUGINS", "standard")
        .env("DECEPTICON_QUANTUM_API_TOKEN", "test-api-token")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let base = format!("http://127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !client
        .get(format!("{base}/ok"))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
    {
        let exited = server.0.try_wait().unwrap();
        assert!(
            exited.is_none() && Instant::now() < deadline,
            "server did not serve /ok ({exited:?}): {}",
            fs::read_to_string(&stderr).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (server, base)
}

fn token_client() -> Client {
    let mut headers = header::HeaderMap::new();
    headers.insert("x-api-key", "test-api-token".parse().unwrap());
    Client::builder()
        .no_proxy()
        .default_headers(headers)
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn server_process_toggles_the_real_plugin_graphs() {
    let temp = tempfile::tempdir().unwrap();
    let client = token_client();
    let gateway = healthy_gateway().await;
    let (_server, base) = start_server(temp.path(), &client, Some(&gateway)).await;
    assert_eq!(enabled(&client, &base).await, [true, false]);

    let anonymous = Client::builder().no_proxy().build().unwrap();
    let refused = anonymous
        .post(format!("{base}/_decepticon/bundles/plugins/enable"))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(enabled(&client, &base).await, [true, false]);

    let (status, body) = toggle(&client, &base, "plugins", "enable").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["graphs"], json!(PLUGIN_GRAPH_IDS));
    assert_eq!(enabled(&client, &base).await, [true, true]);
    for id in PLUGIN_GRAPH_IDS {
        let assistant: Value = client
            .get(format!("{base}/assistants/{}", default_assistant_id(id)))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        // Sized from the compiled graph rather than the process default.
        assert!(
            assistant["config"]["recursion_limit"].as_u64() > Some(0),
            "{assistant}"
        );
    }

    let (status, body) = toggle(&client, &base, "plugins", "disable").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(enabled(&client, &base).await, [true, false]);
}

#[tokio::test(flavor = "multi_thread")]
async fn server_process_without_openshell_refuses_to_enable_plugins() {
    let temp = tempfile::tempdir().unwrap();
    let client = token_client();
    let (_server, base) = start_server(temp.path(), &client, None).await;
    let (status, body) = toggle(&client, &base, "plugins", "enable").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(enabled(&client, &base).await, [true, false]);
}
