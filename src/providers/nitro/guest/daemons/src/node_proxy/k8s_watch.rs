use std::sync::Arc;

use tokio::sync::watch;

use crate::common::k8s_watch::{live_pod_tuples, spawn_k8s_pod_watch_generic, K8sWatchOptions};
use crate::node_proxy::session::NodeProxyState;

pub fn spawn_k8s_pod_watch(
    state: Arc<NodeProxyState>,
    stop_rx: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let st_evt = state.clone();
    let st_list = state.clone();
    spawn_k8s_pod_watch_generic(
        K8sWatchOptions {
            config: state.config.k8s_watch.clone(),
            log_prefix: "node-proxy",
            namespace_override: None,
            label_selector: None,
            on_pod_event: Some(Arc::new(move |event_type, pod| {
                st_evt.evict_for_pod_event(
                    event_type,
                    &pod.metadata.name,
                    &pod.metadata.uid,
                    &pod.status.pod_ip,
                    &pod.status.phase,
                );
            })),
            on_pod_list: Some(Arc::new(move |pods, listed_before| {
                let live = live_pod_tuples(pods);
                st_list.reconcile_live_pods(&live, Some(listed_before));
            })),
        },
        stop_rx,
    )
}
