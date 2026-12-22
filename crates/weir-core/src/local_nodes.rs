//! Unified self-built node store: merges locally parsed URIs into one
//! Local Nodes profile. Persistence happens only after the existing profile
//! preflight succeeds.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use weir_contract::{RuntimePaths, local_nodes as parser, weir_text};

pub struct PreparedLocalNodes {
    pub nodes: Vec<Value>,
    pub yaml: String,
}

pub fn prepare_import(paths: &RuntimePaths, raw: &str) -> Result<PreparedLocalNodes, String> {
    let incoming = match parser::detect_import(raw).map_err(|err| err.message())? {
        parser::ImportInput::Nodes(nodes) => nodes,
        parser::ImportInput::RemoteUrl(_) => {
            return Err(weir_text!(
                "远程订阅链接请使用订阅导入",
                "Remote subscription links use the subscription import flow"
            )
            .to_string());
        }
        parser::ImportInput::Yaml(_) => {
            return Err(weir_text!(
                "请粘贴节点 URI 或 Base64 节点列表",
                "Paste node URIs or a Base64 node list"
            )
            .to_string());
        }
    };
    if incoming.is_empty() {
        return Err(weir_text!("没有可导入的节点", "No usable nodes to import").to_string());
    }
    let existing = load_nodes(&paths.home);
    let merged = parser::merge_local_nodes(&existing, &incoming);
    let yaml = parser::render_local_profile(&merged);
    Ok(PreparedLocalNodes {
        nodes: merged,
        yaml,
    })
}

pub fn load_nodes(home: &Path) -> Vec<Value> {
    let Ok(bytes) = fs::read(home.join(parser::LOCAL_NODES_STORE_FILE)) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Vec::new();
    };
    match value {
        Value::Array(nodes) => nodes,
        Value::Object(mut map) => map
            .remove("nodes")
            .and_then(|nodes| nodes.as_array().cloned())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub fn save_nodes(home: &Path, nodes: &[Value]) -> Result<(), String> {
    fs::create_dir_all(home).map_err(|err| err.to_string())?;
    let path = home.join(parser::LOCAL_NODES_STORE_FILE);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(&json!({
        "version": 1,
        "nodes": nodes,
    }))
    .map_err(|err| err.to_string())?;
    fs::write(&tmp, body).map_err(|err| err.to_string())?;
    let _ = crate::tun::protect_private_file(&tmp);
    fs::rename(&tmp, &path).map_err(|err| err.to_string())?;
    let _ = crate::tun::protect_private_file(&path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{load_nodes, prepare_import, save_nodes};
    use weir_contract::RuntimePaths;

    #[test]
    fn prepare_import_merges_successive_batches_and_keeps_single_group() {
        let home = std::env::temp_dir().join(format!(
            "weir-local-nodes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&home);
        let first = prepare_import(
            &paths,
            "trojan://first@a.example.test:443#Primary\nvless://11111111-2222-3333-4444-555555555555@b.example.test:443#Second",
        )
        .expect("first batch");
        assert_eq!(first.nodes.len(), 2);
        save_nodes(&home, &first.nodes).expect("persist first batch");

        let second = prepare_import(
            &paths,
            "trojan://updated@a.example.test:8443#Primary\nhy2://third@c.example.test:443#Third",
        )
        .expect("second batch");
        assert_eq!(second.nodes.len(), 3);
        assert_eq!(second.nodes[0]["port"], 8443);
        assert_eq!(load_nodes(&home).len(), 2);

        let profile: serde_json::Value = serde_json::from_str(&second.yaml).expect("profile json");
        assert_eq!(profile["proxies"].as_array().unwrap().len(), 3);
        assert_eq!(profile["proxy-groups"].as_array().unwrap().len(), 1);
        assert_eq!(profile["proxy-groups"][0]["proxies"][3], "DIRECT");
        assert_eq!(profile["dns"]["enable"], true);
        let cleaned = crate::subscription::clean_local_nodes_profile(&second.yaml)
            .expect("local nodes profile passes existing cleaning");
        let cleaned_doc: serde_yaml::Value =
            serde_yaml::from_str(&cleaned.yaml).expect("cleaned profile yaml");
        let cleaned_root = cleaned_doc.as_mapping().expect("mapping");
        assert!(
            cleaned_root
                .get(serde_yaml::Value::String("dns".to_string()))
                .is_some(),
            "self-built profile keeps its clean DNS template"
        );
        assert_eq!(cleaned.total_proxies, 3);
        assert!(
            prepare_import(&paths, "https://sub.example.test/x").is_err(),
            "remote URLs stay on the network import path"
        );
        assert!(
            prepare_import(&paths, "proxies:\n  - {name: A, type: trojan}").is_err(),
            "raw YAML stays on the local YAML import path"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
