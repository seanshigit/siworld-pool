use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use siworld_randomx_pow::{Cache, Implementation};

fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_siworld-pool-hash"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn digest(cache: &Cache, seed: [u8; 32], nonce: u64) -> String {
    let mut input = b"SIWORLD/RandomX/PoW/v1\0".to_vec();
    input.extend_from_slice(&seed);
    input.extend_from_slice(&nonce.to_le_bytes());
    cache
        .vm()
        .unwrap()
        .hash(&input)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn hashes_streamed_headers_and_recovers_after_an_invalid_nonce() {
    let key = "53".repeat(32);
    let seed = "ac".repeat(32);
    let input = format!(
        "{key} {seed} 0123456789abcdef\n{key} {seed} 00000000000000+1\n{key} {seed} 0000000000000001\n"
    );
    let output = run(&[], &input);
    assert!(output.status.success(), "{:?}", output);

    let cache = Cache::new(&[0x53; 32], Implementation::Portable).unwrap();
    let first = digest(&cache, [0xac; 32], 0x0123_4567_89ab_cdef);
    let last = digest(&cache, [0xac; 32], 1);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{first}\nerror\n{last}\n")
    );
}

#[test]
fn search_filters_at_the_strict_big_endian_share_target() {
    let key = "53".repeat(32);
    let seed = "ac".repeat(32);
    let nonce = "0000000000000001";
    let target = "ff".repeat(32);
    let output = run(&["search", &key, &seed, nonce, "2", &target], "");
    assert!(output.status.success(), "{:?}", output);

    let cache = Cache::new(&[0x53; 32], Implementation::Portable).unwrap();
    let first = digest(&cache, [0xac; 32], 1);
    let second = digest(&cache, [0xac; 32], 2);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{nonce} {first}\n0000000000000002 {second}\n")
    );

    let output = run(&["search", &key, &seed, nonce, "1", &first], "");
    assert!(output.status.success(), "{:?}", output);
    assert!(output.stdout.is_empty());
}

#[test]
fn search_rejects_nonce_ranges_that_would_wrap() {
    let key = "53".repeat(32);
    let seed = "ac".repeat(32);
    let target = "ff".repeat(32);
    let output = run(
        &["search", &key, &seed, "ffffffffffffffff", "2", &target],
        "",
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn hashes_siworld_public_testnet_headers() {
    // Public wallet header export, pinned to the sealed public testnet genesis.
    let key = "4a3ffb63a975b326c482a7ac4da65e304fa89ee630e1d370a2545a08004050a1";
    let first = "1c1a430ee0a8d9dd1fa25bca33d6c6b0b769eb19d998a39914084bfdef075090";
    let second = "5c4a171bd9d6b24ed03300ce79539618066682110e52122238d8d2fb4d7f0ba5";
    let output = run(
        &[],
        &format!("{key} {first} 0000000000008a6a\n{key} {second} 000000000000081c\n"),
    );
    assert!(output.status.success(), "{output:?}");
    let hashes = String::from_utf8(output.stdout).unwrap();
    let expected = [
        (
            "0000f45a7f5da0c956cd1af8cf8d4a036e29f02c09a68db98ae75e556aa2ccf4",
            "00016febe119b09857ab34a31f144ce3cb8ade67d652478016febe119b098579",
        ),
        (
            "00003e2e27709c460bd2bfa3e6dbd0c5e1d809705ffcaf7fce648b4380528a77",
            "0001748c20563b48c20563b48c20563b48c20563b48c20563b48c20563b48c1e",
        ),
    ];
    assert_eq!(hashes.lines().count(), expected.len());
    for (actual, (digest, target)) in hashes.lines().zip(expected) {
        assert_eq!(actual, digest);
        assert!(actual < target);
    }
}

#[test]
fn worker_rejects_invalid_and_oversized_ranges_without_exiting() {
    let key = "53".repeat(32);
    let seed = "ac".repeat(32);
    let target = "ff".repeat(32);
    let input = format!(
        "{key} {seed} 0000000000000000 4097 {target}\n{key} {seed} ffffffffffffffff 2 {target}\n{}\n",
        "x".repeat(600)
    );
    let output = run(&["worker", "2"], &input);
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, b"error\nerror\nerror\n");
}

#[test]
#[ignore = "requires owner-local memory for one complete RandomX dataset"]
fn fast_worker_process_finishes_two_disjoint_jobs_using_the_same_epoch() {
    let key = "53".repeat(32);
    let seed = "ac".repeat(32);
    let target = "ff".repeat(32);
    let input = format!(
        "{key} {seed} 0000000000000001 2 {target}\n{key} {seed} 0000000000000003 2 {target}\n"
    );
    let output = run(&["worker", "2"], &input);
    assert!(output.status.success(), "{:?}", output);

    let cache = Cache::new(&[0x53; 32], Implementation::Portable).unwrap();
    let expected = (1..=4).fold(String::new(), |mut rows, nonce| {
        rows.push_str(&format!(
            "{nonce:016x} {}\n",
            digest(&cache, [0xac; 32], nonce)
        ));
        if nonce % 2 == 0 {
            rows.push_str("done\n");
        }
        rows
    });
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
}
