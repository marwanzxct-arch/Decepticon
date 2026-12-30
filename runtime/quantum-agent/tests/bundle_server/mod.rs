//! The operator routes on a real Quantum API, with stand-in graphs for both bundles.

use decepticon_quantum_runtime::{
    operator_api::{self, BundleRuntime},
    runtime_bundles::{PLUGIN_GRAPH_IDS, STANDARD_GRAPH_IDS},
};
use quantum_agent_api::{ServerConfig, launch::Setup};
use quantum_agent_harness::quantum_agent::{channels::Channel, errors::fail, prelude::*};
use serde_json::json;

pub struct BundleServer {
    pub base: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for BundleServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn graph() -> Result<Graph, Fail> {
    let mut graph = StateGraph::new([("count", Channel::LastValue)]);
    graph.add_node(
        "count",
        node_fn(|_state, _ctx| async { Ok(vec![("count".to_owned(), CVal::json(json!(1)))]) }),
    )?;
    graph.add_edge(START, "count")?;
    graph.add_edge("count", END)?;
    graph.compile(CompileOpts::default())
}

/// Declare every bundle graph and start with `active` enabled. The graph named
/// by `broken` fails to compile.
pub async fn serve(active: &[&str], runtime: BundleRuntime, broken: Option<&str>) -> BundleServer {
    let mut setup = Setup::default();
    for id in STANDARD_GRAPH_IDS.iter().chain(PLUGIN_GRAPH_IDS) {
        let fails = broken == Some(*id);
        setup
            .dormant_graph(id, move || {
                if fails {
                    return Err(fail("ValueError", "stand-in graph failed to compile"));
                }
                graph()
            })
            .unwrap();
    }
    for id in active {
        setup.initially_enable(id).unwrap();
    }
    setup.routes(operator_api::routes(runtime));
    let mut config = ServerConfig::in_memory(setup.graphs);
    config.http.app = setup.routes;
    let router = quantum_agent_api::app(config).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    BundleServer { base, task }
}
