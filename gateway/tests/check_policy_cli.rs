use std::path::Path;
use std::process::Command;

#[test]
fn test_check_policy_cli_exit_codes_and_warnings() {
    let bin = env!("CARGO_BIN_EXE_agent-guard-gateway");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let lock_path = root.join("policies/tools.lock.json");

    // 1. Valid shipped policy files exit 0 with no secrets or Redis
    for rel in [
        "policies/default.yaml",
        "policies/bench.yaml",
        "deploy/helm/agent-guard/files/default.yaml",
    ] {
        let out = Command::new(bin)
            .env_clear()
            .arg("--check-policy")
            .arg("--policy")
            .arg(root.join(rel))
            .arg("--tools-lock")
            .arg(&lock_path)
            .output()
            .expect("failed to execute gateway binary");
        assert!(
            out.status.success(),
            "--check-policy failed for valid policy {rel}: status={:?} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("delete_record") && combined.contains("fetch_inbox"),
            "expected inspector: none warnings for {rel}, got: {combined}"
        );
    }

    // 2. Valid policy with unmatchable allowed_sql_tables and unreachable role entries exits 0 and logs warnings
    let warn_policy = std::env::temp_dir().join(format!(
        "ag_check_policy_warn_{}.yaml",
        uuid::Uuid::new_v4()
    ));
    std::fs::write(
        &warn_policy,
        r#"
version: "1.0"
defaults:
  max_body_bytes: 262144
  default_action: deny
  rate_limit_per_minute: 60
  loop_detection_threshold: 4
  session_token_budget: 10000
  hitl_ttl_seconds: 300
tools:
  query_db:
    risk: low
    estimated_tokens: 200
    inspector: sql_readonly
tenants:
  tenant-warn:
    allowed_sql_tables:
      - only
      - " sales "
    allowed_prompts:
      - summarize_sales
    allowed_resource_uri_prefixes:
      - file:///data/tenant-warn/public
    roles:
      analyst:
        allowed_tools: [query_db]
        allowed_prompts: [orphan_prompt]
        allowed_resource_uri_prefixes: [file:///data/tenant-warn/orphan]
"#,
    )
    .unwrap();
    let out = Command::new(bin)
        .env_clear()
        .arg("--check-policy")
        .arg("--policy")
        .arg(&warn_policy)
        .arg("--tools-lock")
        .arg(&lock_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&warn_policy);
    assert!(
        out.status.success(),
        "expected exit 0 for warning policy, got {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for expected in [
        "tenant-warn",
        "only",
        " sales ",
        "orphan_prompt",
        "file:///data/tenant-warn/orphan",
    ] {
        assert!(
            combined.contains(expected),
            "expected warning mentioning '{expected}', got: {combined}"
        );
    }

    // 3. Invalid policies exit non-zero
    for (label, needle, yaml) in [
        (
            "duplicate_tool",
            "query_db",
            r#"
version: "1.0"
defaults:
  max_body_bytes: 262144
  default_action: deny
  rate_limit_per_minute: 60
  loop_detection_threshold: 4
  session_token_budget: 10000
  hitl_ttl_seconds: 300
tools:
  query_db:
    risk: low
    estimated_tokens: 200
    inspector: sql_readonly
  query_db:
    risk: low
    estimated_tokens: 200
    inspector: none
tenants: {}
"#,
        ),
        (
            "default_action_allow",
            "default_action",
            r#"
version: "1.0"
defaults:
  max_body_bytes: 262144
  default_action: allow
  rate_limit_per_minute: 60
  loop_detection_threshold: 4
  session_token_budget: 10000
  hitl_ttl_seconds: 300
tools: {}
tenants: {}
"#,
        ),
    ] {
        let bad_policy = std::env::temp_dir().join(format!(
            "ag_check_policy_bad_{label}_{}.yaml",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&bad_policy, yaml).unwrap();
        let out = Command::new(bin)
            .env_clear()
            .arg("--check-policy")
            .arg("--policy")
            .arg(&bad_policy)
            .arg("--tools-lock")
            .arg(&lock_path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&bad_policy);
        assert!(
            !out.status.success(),
            "expected non-zero exit for invalid policy {label}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(needle),
            "expected error for {label} mentioning '{needle}', got: {stderr}"
        );
    }

    // 4. Missing policy file exits non-zero
    let missing_policy = std::env::temp_dir().join("ag_nonexistent_policy_987654.yaml");
    let out = Command::new(bin)
        .env_clear()
        .arg("--check-policy")
        .arg("--policy")
        .arg(&missing_policy)
        .arg("--tools-lock")
        .arg(&lock_path)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected non-zero exit for missing policy file"
    );

    // 5. Missing tools lock file exits non-zero
    let missing_lock = std::env::temp_dir().join("ag_nonexistent_tools_lock_987654.json");
    let out = Command::new(bin)
        .env_clear()
        .arg("--check-policy")
        .arg("--policy")
        .arg(root.join("policies/default.yaml"))
        .arg("--tools-lock")
        .arg(&missing_lock)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected non-zero exit for missing tools lock file"
    );

    // 6. --policy=/--tools-lock= forms and env-var fallback work in --check-policy mode (even with RUST_LOG=error)
    let out = Command::new(bin)
        .env_clear()
        .env("RUST_LOG", "error")
        .arg("--check-policy")
        .arg(format!(
            "--policy={}",
            root.join("policies/default.yaml").display()
        ))
        .arg(format!("--tools-lock={}", lock_path.display()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected --policy=/--tools-lock= to succeed"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("delete_record")
            && combined.contains("fetch_inbox")
            && combined.contains("policy and tools lock check passed"),
        "expected --check-policy warnings and pass log even with RUST_LOG=error, got: {combined}"
    );

    let out = Command::new(bin)
        .current_dir(std::env::temp_dir())
        .env_clear()
        .env("POLICY_PATH", root.join("policies/default.yaml"))
        .env("TOOLS_LOCK_PATH", &lock_path)
        .arg("--check-policy")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected POLICY_PATH/TOOLS_LOCK_PATH fallback to succeed from temp_dir"
    );

    // 7. Unknown flag and missing flag value fail non-zero
    for args in [
        vec!["--check-policy", "--unknown-flag"],
        vec!["--check-policy", "--policy"],
    ] {
        let out = Command::new(bin).env_clear().args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for args {args:?}"
        );
    }

    // 8. Policy/lock flags or positional path without --check-policy fail with explicit message
    for args in [
        vec!["--policy", "policies/default.yaml"],
        vec!["--policy=policies/default.yaml"],
        vec!["--tools-lock", "policies/tools.lock.json"],
        vec!["policies/default.yaml"],
    ] {
        let out = Command::new(bin).env_clear().args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for args {args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("require --check-policy"),
            "expected 'require --check-policy' for args {args:?}, got: {stderr}"
        );
    }
}
