use std::process::Command;

/// Gets the path of the `hwtrust` binary that works with `atest` and `Cargo`.
fn hwtrust_bin() -> &'static str {
    option_env!("CARGO_BIN_EXE_hwtrust").unwrap_or("./hwtrust")
}

fn assert_success(output: std::process::Output) {
    if !output.status.success() {
        panic!(
            "assertion failed: output.status.success()\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn exit_code_for_good_chain() {
    let output = Command::new(hwtrust_bin())
        .args(["dice-chain", "--allow-any-mode", "testdata/dice/valid_ed25519.chain"])
        .output()
        .unwrap();
    assert_success(output);
}

#[test]
fn exit_code_for_bad_chain() {
    let output = Command::new(hwtrust_bin())
        .args(["dice-chain", "testdata/dice/bad_p256.chain"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn factory_csr_empty_input_fails() {
    let output = Command::new(hwtrust_bin())
        .args(["dice-chain", "testdata/dice/bad_p256.chain"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn factory_csr_multiple_valid_csrs_succeeds() {
    // Input file intentionally has some blank lines, ensuring we skip over them expectedly
    let output = Command::new(hwtrust_bin())
        .args(["factory-csr", "testdata/factory_csr/all_versions_valid.json"])
        .output()
        .unwrap();
    assert_success(output);
}

#[test]
fn factory_csr_widevine_v19_profile_succeeds() {
    let output = Command::new(hwtrust_bin())
        .args(["factory-csr", "testdata/factory_csr/widevine_v19_profile_csr.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn factory_csr_widevine_v20_profile_succeeds() {
    let output = Command::new(hwtrust_bin())
        .args(["factory-csr", "testdata/factory_csr/widevine_v20_profile_csr.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn factory_csr_one_invalid_csr_of_multiple_fails() {
    let output = Command::new(hwtrust_bin())
        .args(["factory-csr", "testdata/factory_csr/all_versions_invalid.json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn exit_code_for_good_csr() {
    let output =
        Command::new(hwtrust_bin()).args(["csr", "testdata/csr/valid_csr.cbor"]).output().unwrap();
    assert_success(output);
}

#[test]
fn exit_code_for_bad_csr() {
    let output =
        Command::new(hwtrust_bin()).args(["csr", "testdata/csr/bad_csr.cbor"]).output().unwrap();
    assert!(!output.status.success());
}

#[test]
fn exit_code_for_good_chain_with_uds_certs() {
    let output = Command::new(hwtrust_bin())
        .args([
            "dice-chain",
            "testdata/dice/v3_p256_valid_with_uds_certs.chain",
            "--uds-certs",
            "testdata/uds/v3_p256_valid_with_uds_certs.uds.0.der",
            "testdata/uds/v3_p256_valid_with_uds_certs.uds.1.der",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn exit_code_for_mismatched_chain_with_uds_certs() {
    let output = Command::new(hwtrust_bin())
        .args([
            "dice-chain",
            "testdata/dice/v3_p256_mismatched_uds_certs.chain",
            "--uds-certs",
            "testdata/uds/v3_p256_mismatched_uds_certs.uds.0.der",
            "testdata/uds/v3_p256_mismatched_uds_certs.uds.1.der",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn factory_csr_with_uds_intermediate_path_dir_succeeds() {
    let output = Command::new(hwtrust_bin())
        .args([
            "factory-csr",
            "--uds-intermediate-path",
            "testdata/uds",
            "testdata/factory_csr/v3_p256_valid_with_uds_certs.json",
        ])
        .output()
        .unwrap();
    assert_success(output);
}

#[test]
fn factory_csr_with_uds_intermediate_path_file_succeeds() {
    let output = Command::new(hwtrust_bin())
        .args([
            "factory-csr",
            "--uds-intermediate-path",
            "testdata/uds/v3_p256_valid_with_uds_certs.uds.0.der",
            "testdata/factory_csr/v3_p256_valid_with_uds_certs.json",
        ])
        .output()
        .unwrap();
    assert_success(output);
}

#[test]
fn factory_csr_with_invalid_uds_intermediate_path_fails() {
    let output = Command::new(hwtrust_bin())
        .args([
            "factory-csr",
            "--uds-intermediate-path",
            "non_existent_directory",
            "testdata/factory_csr/v3_p256_valid_with_uds_certs.json",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
