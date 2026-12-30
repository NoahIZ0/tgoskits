use std::{
    fs,
    path::{Path, PathBuf},
};

use harness_suite::{
    adapter::manifest::{AgentManifest, DIMENSIONS},
    mock::json::Json,
};

#[test]
fn every_adapter_manifest_parses_and_declares_known_capabilities() {
    let adapters = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../adapters");
    let mut count = 0;
    for entry in fs::read_dir(&adapters).expect("read adapters directory") {
        let path = entry.expect("adapter entry").path();
        let manifest_path = path.join("adapter.json");
        if !manifest_path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&manifest_path).expect("read adapter manifest");
        let manifest = AgentManifest::parse(&Json::parse(&text).expect("adapter JSON"))
            .unwrap_or_else(|err| panic!("{}: {err}", manifest_path.display()));
        assert!(!manifest.id.is_empty(), "{}", manifest_path.display());
        for cap in &manifest.caps {
            assert!(
                DIMENSIONS.contains(&cap.as_str()),
                "{} declares unknown capability {cap}",
                manifest_path.display()
            );
        }
        count += 1;
    }
    assert!(count > 0, "expected at least one adapter manifest");
    assert!(adapters.join("dsh/adapter.json").is_file());
}

#[test]
fn dsh_manifest_has_expected_tool_bindings_and_launch() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../adapters/dsh/adapter.json");
    let text = fs::read_to_string(path).expect("read DSH manifest");
    let manifest =
        AgentManifest::parse(&Json::parse(&text).expect("DSH JSON")).expect("DSH manifest");
    assert_eq!(manifest.id, "dsh");
    assert_eq!(manifest.version, "0.3.0-rc.4");
    assert!(
        manifest
            .launch
            .cmd
            .iter()
            .any(|arg| arg.contains("{cli_dir}"))
    );
    for key in ["write", "read", "edit", "shell"] {
        let tool = manifest
            .tools
            .get(key)
            .and_then(|spec| spec.as_ref())
            .unwrap_or_else(|| panic!("missing DSH tool {key}"));
        assert!(
            !tool.input_template.is_empty(),
            "{key} needs input_template"
        );
    }
}
