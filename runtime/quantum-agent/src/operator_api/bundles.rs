//! Plugin bundle inventory and runtime activation, matching Python
//! `server/plugins_api.py`.
//!
//! Activation is process-local and does not survive a restart;
//! `DECEPTICON_PLUGINS` still selects the startup bundles.

use std::collections::BTreeMap;

use axum::{Extension, Json, extract::Path, http::StatusCode};
use quantum_agent_api::{App, GraphRegistry, error::ApiError};
use serde::Serialize;

use crate::{
    assistant_limits,
    runtime_bundles::{
        PLUGIN_GRAPH_IDS, PluginResolution, RuntimeBundles, STANDARD_GRAPH_IDS,
        selected_plugin_resolution,
    },
    step_budget::DEFAULT_STEPS,
};

const STANDARD: &str = "standard";
const PLUGINS: &str = "plugins";
// These are the two OSS bundles in the Python graph manifest. Their order is
// part of the CLI inventory response; enabled state comes from Quantum's
// live graph registry, never from the manifest or environment alone.
const BUNDLES: [(&str, &[&str]); 2] = [(STANDARD, STANDARD_GRAPH_IDS), (PLUGINS, PLUGIN_GRAPH_IDS)];

/// What the server process knows about its bundles beyond the graph registry.
#[derive(Clone, Copy, Debug)]
pub struct BundleRuntime {
    /// Whether an admitted OpenShell workspace backs the plugin graphs.
    pub admitted_openshell: bool,
    /// The coordinator step budget, used to size recursion limits.
    pub step_limit: usize,
}

impl Default for BundleRuntime {
    fn default() -> Self {
        Self {
            admitted_openshell: false,
            step_limit: DEFAULT_STEPS,
        }
    }
}

#[derive(Serialize)]
struct BundleStatus {
    name: &'static str,
    enabled: bool,
    graphs: &'static [&'static str],
}

#[derive(Serialize)]
pub(super) struct BundlesResponse {
    bundles: [BundleStatus; 2],
    toggle_supported: bool,
    resolution: PluginResolution,
}

#[derive(Serialize)]
pub(super) struct ToggleResponse {
    bundle: &'static str,
    enabled: bool,
    graphs: Vec<&'static str>,
    skipped: Vec<&'static str>,
}

/// A bundle can be toggled only when the process declared every graph in it.
fn declared(registry: &GraphRegistry, graphs: &[&str]) -> bool {
    graphs.iter().all(|id| registry.is_known(id))
}

fn resolve(name: &str) -> Result<(&'static str, &'static [&'static str]), ApiError> {
    BUNDLES
        .into_iter()
        .find(|(known, _)| *known == name)
        .ok_or_else(|| ApiError::not_found(format!("unknown bundle: '{name}'")))
}

pub(super) async fn list(
    Extension(app): Extension<App>,
) -> Result<Json<BundlesResponse>, StatusCode> {
    Ok(Json(BundlesResponse {
        bundles: BUNDLES.map(|(name, graphs)| BundleStatus {
            name,
            enabled: graphs.iter().all(|id| app.graphs.is_active(id)),
            graphs,
        }),
        toggle_supported: BUNDLES
            .iter()
            .all(|(_, graphs)| declared(&app.graphs, graphs)),
        resolution: selected_plugin_resolution().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    }))
}

pub(super) async fn enable(
    Extension(app): Extension<App>,
    Extension(runtime): Extension<BundleRuntime>,
    Path(name): Path<String>,
) -> Result<Json<ToggleResponse>, ApiError> {
    let (name, graphs) = resolve(&name)?;
    // Startup refuses plugin graphs without an admitted workspace. A runtime
    // toggle must not get around that check.
    RuntimeBundles {
        standard: name == STANDARD,
        plugins: name == PLUGINS,
    }
    .require_admitted_plugins(runtime.admitted_openshell)
    .map_err(ApiError::conflict)?;
    let response = toggle(&app, name, graphs, true).await?;

    let limits: BTreeMap<_, _> = assistant_limits::graph_limits(&app.graphs, runtime.step_limit)
        .into_iter()
        .filter(|(id, _)| response.graphs.contains(&id.as_str()))
        .collect();
    if let Err(error) = assistant_limits::store(&app, &limits).await {
        // Do not leave graphs running with a recursion limit sized for another graph.
        app.set_graphs_active(&response.graphs, false).await?;
        return Err(error);
    }
    Ok(Json(response))
}

pub(super) async fn disable(
    Extension(app): Extension<App>,
    Path(name): Path<String>,
) -> Result<Json<ToggleResponse>, ApiError> {
    if name == STANDARD {
        return Err(ApiError::bad_request(
            "'standard' bundle cannot be disabled — it carries the core orchestrator. \
             Set DECEPTICON_PLUGINS at startup to ship a custom baseline.",
        ));
    }
    let (name, graphs) = resolve(&name)?;
    toggle(&app, name, graphs, false).await.map(Json)
}

async fn toggle(
    app: &App,
    bundle: &'static str,
    ids: &'static [&'static str],
    active: bool,
) -> Result<ToggleResponse, ApiError> {
    // Every graph is prepared before any becomes active, so a failure changes nothing.
    let changed = app.set_graphs_active(ids, active).await?;
    let mut response = ToggleResponse {
        bundle,
        enabled: active,
        graphs: Vec::new(),
        skipped: Vec::new(),
    };
    for (id, changed) in ids.iter().zip(changed) {
        if changed {
            response.graphs.push(id);
        } else {
            response.skipped.push(id);
        }
    }
    Ok(response)
}
