//! Exclusive continuous service for a disposable native engineering network.
//! Private atomic exports permit monitoring without polling the live database.
use crate::{
    local,
    pool::{MAX_ENTRIES, MIN_READY, Pool},
    producer,
    proofs::{NativeProver, NativeVerifier},
    state::State,
    store::Store,
    wire::Hash,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod transition_admission;
pub fn checkpoint_transition_check_offline(directory: &Path) -> Result<Value, String> {
    transition_admission::check(directory)
}

#[cfg(feature = "native-p2p")]
mod checkpoint_control;
#[cfg(feature = "native-p2p")]
mod fixture_control;
#[cfg(feature = "native-p2p")]
pub use fixture_control::request_fixture_admission;
#[cfg(feature = "native-p2p")]
pub mod network;
#[cfg(feature = "native-p2p")]
pub use checkpoint_control::{request_checkpoint_qualification, request_checkpoint_signing};

#[cfg(all(feature = "native-p2p", feature = "checkpoint-stale-acceptance", unix))]
mod stale_acceptance;
#[cfg(all(feature = "native-p2p", feature = "checkpoint-stale-acceptance", unix))]
pub use stale_acceptance::request as request_checkpoint_stale_probe;

pub const LEASE_FILE: &str = "service.lock";
pub const STATUS_FILE: &str = "service-status.json";
pub const OBSERVATION_TARGET_MS: u64 = 86_400_000;
const EXPORT_INTERVAL: Duration = Duration::from_secs(5);
const MAX_JSON_BYTES: u64 = 65_536;
const MAX_CLOCK_DRIFT_MS: u64 = 30_000;
const POW_ITERATIONS: u64 = 64;

pub(super) fn configure_storage_startup(store: &mut Store) -> Result<(), String> {
    let pruning = crate::storage_policy::CheckpointPruning::from_environment()?;
    let role = std::env::var("SIWORLD_STORAGE_ROLE").ok();
    let blocks = std::env::var("SIWORLD_STORAGE_KEEP_BLOCKS").ok();
    if let Some(policy) =
        crate::storage_policy::StartupPolicy::parse(role.as_deref(), blocks.as_deref())?
    {
        store.configure_storage(policy.role)?;
        if let Some(blocks) = policy.local_blocks {
            store.configure_local_proof_blocks(blocks)?;
        }
    }
    store.configure_checkpoint_pruning(pruning);
    Ok(())
}

fn wall_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes epoch".to_owned())?
        .as_millis()
        .try_into()
        .map_err(|_| "system clock exceeds supported range".into())
}
fn elapsed_ms(start: Instant, now: Instant) -> u64 {
    now.saturating_duration_since(start)
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len() && a.modified().ok() == b.modified().ok()
    }
}
fn private(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}
fn check_directory(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        siworld_miner_platform::Directory::open(path)?.check()?;
    }
    let meta = fs::symlink_metadata(path).map_err(|_| "service directory unavailable")?;
    if !meta.is_dir() || meta.file_type().is_symlink() || !private(&meta) {
        return Err("service directory must be real and private".into());
    }
    Ok(())
}
fn create_directory(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        if path
            .try_exists()
            .map_err(|_| "service directory unavailable")?
        {
            return check_directory(path);
        }
        return siworld_miner_platform::Directory::create(path)?.check();
    }
    #[cfg(not(windows))]
    {
        let mut options = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            options.mode(0o700);
        }
        match options.create(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err("private service directory creation failed".into()),
        }
        check_directory(path)
    }
}
fn new_file(path: &Path) -> Result<File, String> {
    #[cfg(windows)]
    {
        return siworld_miner_platform::create_private(path);
    }
    #[cfg(not(windows))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .map_err(|_| "refusing to overwrite service evidence".into())
    }
}
fn checked_file(path: &Path, write: bool, max: u64) -> Result<File, String> {
    #[cfg(windows)]
    {
        let file = siworld_miner_platform::read_private(path, write)?;
        if file
            .metadata()
            .map_err(|_| "private metadata unavailable")?
            .len()
            > max
        {
            return Err("private file size limit".into());
        }
        return Ok(file);
    }
    #[cfg(not(windows))]
    {
        let before = fs::symlink_metadata(path).map_err(|_| "private service file unavailable")?;
        if !before.is_file()
            || before.file_type().is_symlink()
            || !private(&before)
            || before.len() > max
        {
            return Err("invalid private service file".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .write(write)
            .open(path)
            .map_err(|_| "private service file open failed")?;
        let opened = file
            .metadata()
            .map_err(|_| "private service file metadata unavailable")?;
        let after =
            fs::symlink_metadata(path).map_err(|_| "private service file changed while opening")?;
        if !same_file(&before, &opened)
            || !same_file(&opened, &after)
            || !after.is_file()
            || after.file_type().is_symlink()
            || !private(&opened)
            || opened.len() > max
        {
            return Err("private service file changed while opening".into());
        }
        Ok(file)
    }
}
fn sync_directory(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        return check_directory(path);
    }
    #[cfg(not(windows))]
    {
        File::open(path)
            .and_then(|f| f.sync_all())
            .map_err(|_| "service directory durability failed".into())
    }
}
fn json_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| "service JSON encoding failed")?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_JSON_BYTES {
        return Err("service JSON byte limit".into());
    }
    Ok(bytes)
}
fn write_once(path: &Path, value: &Value) -> Result<(), String> {
    let bytes = json_bytes(value)?;
    let _budget = crate::storage_budget::auxiliary_write(path, bytes.len() as u64, false)?;
    let parent = path
        .parent()
        .ok_or("service evidence requires a parent directory")?;
    check_directory(parent)?;
    let mut file = new_file(path)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "immutable service evidence durability failed")?;
    sync_directory(parent)
}
fn read_json(path: &Path) -> Result<Value, String> {
    let mut file = checked_file(path, false, MAX_JSON_BYTES)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "service JSON read failed")?;
    if bytes.len() as u64 > MAX_JSON_BYTES {
        return Err("service JSON byte limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid service JSON".into())
}

/// OS lifetime lock. Opening the file never truncates evidence. All callers
/// acquire this lease before touching the database or constructing a prover.
pub struct Lease {
    _file: File,
}
impl Lease {
    pub fn acquire(directory: &Path) -> Result<Self, String> {
        check_directory(directory)?;
        let path = directory.join(LEASE_FILE);
        let file = match new_file(&path) {
            Ok(file) => file,
            Err(_) => checked_file(&path, true, MAX_JSON_BYTES)?,
        };
        let opened = file
            .metadata()
            .map_err(|_| "service lease metadata unavailable")?;
        let after = fs::symlink_metadata(&path).map_err(|_| "service lease changed")?;
        if !opened.is_file()
            || !same_file(&opened, &after)
            || after.file_type().is_symlink()
            || !private(&opened)
        {
            return Err("invalid service lease".into());
        }
        file.try_lock()
            .map_err(|_| "another service or operation holds the engineering lease")?;
        Ok(Self { _file: file })
    }
}

/// Wall time is admission metadata only; completion always uses Instant.
pub struct ClockGuard {
    started_wall_ms: u64,
    last_wall_ms: u64,
    last_elapsed_ms: u64,
}
impl ClockGuard {
    pub fn new(wall: u64) -> Self {
        Self {
            started_wall_ms: wall,
            last_wall_ms: wall,
            last_elapsed_ms: 0,
        }
    }
    pub fn observe(&mut self, wall: u64, elapsed: u64) -> Result<(), String> {
        if wall < self.last_wall_ms
            || elapsed < self.last_elapsed_ms
            || wall.saturating_sub(self.started_wall_ms).abs_diff(elapsed) > MAX_CLOCK_DRIFT_MS
        {
            return Err("wall-clock discontinuity requires observation restart".into());
        }
        self.last_wall_ms = wall;
        self.last_elapsed_ms = elapsed;
        Ok(())
    }
}
pub fn observation_complete(elapsed: u64) -> bool {
    elapsed >= OBSERVATION_TARGET_MS
}
fn hash_text(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Clone)]
pub struct RunIdentity {
    pub run_id: String,
    process_id: u32,
    network: Hash,
    binary_sha256: String,
    configuration_sha256: String,
    started_unix_ms: u64,
    peer_configuration_sha256: Option<String>,
}
impl RunIdentity {
    pub fn new(
        network: Hash,
        binary: String,
        configuration: String,
        started_unix_ms: u64,
    ) -> Result<Self, String> {
        if network == [0; 32]
            || !hash_text(&binary)
            || !hash_text(&configuration)
            || started_unix_ms == 0
        {
            return Err("invalid service run identity".into());
        }
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).map_err(|_| "OS entropy unavailable for service run")?;
        Ok(Self {
            run_id: local::hex(&entropy),
            process_id: std::process::id(),
            network,
            binary_sha256: binary,
            configuration_sha256: configuration,
            started_unix_ms,
            peer_configuration_sha256: None,
        })
    }
    fn receipt(&self) -> Value {
        json!({"schema_version":1,"run_id":self.run_id,"process_id":self.process_id,"network_id":local::hex(&self.network),"binary_sha256":self.binary_sha256,"configuration_sha256":self.configuration_sha256,"started_unix_ms":self.started_unix_ms,"observation_target_ms":OBSERVATION_TARGET_MS,"peer_configuration_sha256":self.peer_configuration_sha256})
    }
}
pub struct Status {
    started: Instant,
    observation_started: Option<Instant>,
    observation_stopped: Option<Instant>,
    phase: &'static str,
    height: u64,
    tip: Hash,
    state_fingerprint: Hash,
    cumulative_work: String,
    state_available: bool,
    pow_attempts: u64,
    progress_sequence: u64,
    last_progress_elapsed_ms: u64,
    error_code: Option<&'static str>,
    network_status: Option<Value>,
    block_timestamp: u64,
    template_generation_ms: Option<u64>,
    storage_metrics: Option<Value>,
}
impl Status {
    pub fn new(_identity: &RunIdentity) -> Self {
        Self {
            started: Instant::now(),
            observation_started: None,
            observation_stopped: None,
            phase: "starting",
            height: 0,
            tip: [0; 32],
            state_fingerprint: [0; 32],
            cumulative_work: "0".repeat(128),
            state_available: false,
            pow_attempts: 0,
            progress_sequence: 0,
            last_progress_elapsed_ms: 0,
            error_code: None,
            network_status: None,
            block_timestamp: 0,
            template_generation_ms: None,
            storage_metrics: None,
        }
    }
    pub fn observation_elapsed_ms(&self, now: Instant) -> u64 {
        let end = self
            .observation_stopped
            .map_or(now, |stopped| stopped.min(now));
        self.observation_started
            .map_or(0, |start| elapsed_ms(start, end))
    }
    fn state(&mut self, state: &State) {
        self.height = state.height;
        self.block_timestamp = state.timestamp();
        self.tip = state.tip;
        self.state_fingerprint = state.fingerprint();
        self.cumulative_work = local::hex(&state.cumulative_work.to_big_endian());
        self.state_available = true;
    }
    fn progress(&mut self) -> Result<(), String> {
        self.progress_sequence = self
            .progress_sequence
            .checked_add(1)
            .ok_or("service progress sequence exhausted")?;
        self.last_progress_elapsed_ms = elapsed_ms(self.started, Instant::now());
        Ok(())
    }
    pub fn to_json(
        &self,
        identity: &RunIdentity,
        now: Instant,
        sequence: u64,
    ) -> Result<Value, String> {
        let observation = self.observation_elapsed_ms(now);
        let mut value = json!({"schema_version":1,"run_id":identity.run_id,"process_id":identity.process_id,"network_id":local::hex(&identity.network),"binary_sha256":identity.binary_sha256,"configuration_sha256":identity.configuration_sha256,"sequence":sequence,"phase":self.phase,"height":self.height,"tip":local::hex(&self.tip),"state_fingerprint":local::hex(&self.state_fingerprint),"cumulative_work":self.cumulative_work,"state_available":self.state_available,"updated_unix_ms":wall_ms()?,"started_unix_ms":identity.started_unix_ms,"elapsed_monotonic_ms":elapsed_ms(self.started,now),"observation_elapsed_ms":observation,"observation_target_ms":OBSERVATION_TARGET_MS,"observation_complete":observation_complete(observation) && self.error_code.is_none(),"pow_attempts":self.pow_attempts,"progress_sequence":self.progress_sequence,"last_progress_elapsed_ms":self.last_progress_elapsed_ms,"error_code":self.error_code,"network":self.network_status,"peer_configuration_sha256":identity.peer_configuration_sha256});
        value["chain_metrics"] = json!({"last_block_timestamp": self.block_timestamp});
        value["storage_metrics"] = json!(self.storage_metrics);
        value["production_metrics"] = json!({"last_template_generation_ms": self.template_generation_ms,
            "scope": "block-assembly-including-settlement-proof-excluding-pow"});
        Ok(value)
    }
}

#[cfg(not(windows))]
fn remove_owned_temporary(path: &Path, identity: &fs::Metadata) {
    if let Ok(current) = fs::symlink_metadata(path)
        && current.is_file()
        && !current.file_type().is_symlink()
        && same_file(identity, &current)
    {
        let _ = fs::remove_file(path);
    }
}

/// Replace only a private regular destination, using a unique owned temporary.
/// Failure removes that temporary only and preserves pre-existing evidence.
pub fn atomic_json(destination: &Path, value: &Value) -> Result<(), String> {
    // Charge the entire temporary file while the old export still exists.
    let _budget =
        crate::storage_budget::auxiliary_write(destination, json_bytes(value)?.len() as u64, true)?;
    #[cfg(windows)]
    {
        let parent = destination.parent().ok_or("export parent required")?;
        let name = destination
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("export filename required")?;
        return siworld_miner_platform::Directory::open(parent)?.replace(name, &json_bytes(value)?);
    }
    #[cfg(not(windows))]
    {
        let parent = destination
            .parent()
            .ok_or("service export requires a parent directory")?;
        check_directory(parent)?;
        let previous = match fs::symlink_metadata(destination) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() && private(&meta) => {
                Some(meta)
            }
            Ok(_) => return Err("invalid existing service export".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err("service export metadata unavailable".into()),
        };
        let bytes = json_bytes(value)?;
        let mut entropy = [0; 16];
        getrandom::fill(&mut entropy).map_err(|_| "OS entropy unavailable for atomic export")?;
        let temporary = parent.join(format!(".native-status-{}.tmp", local::hex(&entropy)));
        let mut file = new_file(&temporary)?;
        let temporary_identity = file
            .metadata()
            .map_err(|_| "atomic export temporary metadata failed")?;
        let result = (|| {
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|_| "atomic service export durability failed")?;
            match (previous.as_ref(), fs::symlink_metadata(destination)) {
                (Some(before), Ok(after))
                    if same_file(before, &after)
                        && after.is_file()
                        && !after.file_type().is_symlink() => {}
                (None, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err("service export destination changed".into()),
            }
            let current =
                fs::symlink_metadata(&temporary).map_err(|_| "atomic export temporary changed")?;
            if !current.is_file()
                || current.file_type().is_symlink()
                || !same_file(&temporary_identity, &current)
            {
                return Err("atomic export temporary changed".into());
            }
            fs::rename(&temporary, destination)
                .map_err(|_| "atomic service export replacement failed")?;
            sync_directory(parent)
        })();
        if result.is_err() {
            remove_owned_temporary(&temporary, &temporary_identity);
        }
        result
    }
}
pub fn write_run_receipt(directory: &Path, identity: &RunIdentity) -> Result<(), String> {
    check_directory(directory)?;
    let runs = directory.join("service-runs");
    create_directory(&runs)?;
    let run = runs.join(&identity.run_id);
    create_directory(&run)?;
    write_once(&run.join("run.json"), &identity.receipt())?;
    sync_directory(&runs)?;
    sync_directory(directory)
}
fn stop_path(directory: &Path, run_id: &str) -> Result<PathBuf, String> {
    if !hash_text(run_id) {
        return Err("invalid stop request run identity".into());
    }
    Ok(directory.join(format!("service-stop-{run_id}.json")))
}
pub fn write_stop_request(directory: &Path, run_id: &str) -> Result<(), String> {
    check_directory(directory)?;
    let value = json!({"schema_version":1,"run_id":run_id,"operation":"stop"});
    let path = stop_path(directory, run_id)?;
    if path.exists() {
        if read_json(&path)? == value {
            return Ok(());
        }
        return Err("existing stop request is inconsistent".into());
    }
    write_once(&path, &value)
}
pub fn stop_requested(directory: &Path, run_id: &str) -> Result<bool, String> {
    let path = stop_path(directory, run_id)?;
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("stop request metadata unavailable".into()),
        Ok(_) => (),
    }
    if read_json(&path)? != json!({"schema_version":1,"run_id":run_id,"operation":"stop"}) {
        return Err("invalid run-bound stop request".into());
    }
    Ok(true)
}
pub fn exported_status(directory: &Path) -> Result<Value, String> {
    check_directory(directory)?;
    read_json(&directory.join(STATUS_FILE))
}

fn sha256_file(path: &Path, private_required: bool) -> Result<String, String> {
    let mut file = if private_required {
        checked_file(path, false, 1024 * 1024)?
    } else {
        let before = fs::symlink_metadata(path).map_err(|_| "binary identity unavailable")?;
        if !before.is_file() || before.file_type().is_symlink() {
            return Err("binary identity requires a regular file".into());
        }
        let file = File::open(path).map_err(|_| "binary identity read failed")?;
        if !same_file(
            &before,
            &file
                .metadata()
                .map_err(|_| "binary identity metadata failed")?,
        ) {
            return Err("binary identity changed".into());
        }
        file
    };
    let mut hash = Sha256::new();
    let mut bytes = [0u8; 65536];
    loop {
        let n = file.read(&mut bytes).map_err(|_| "identity read failed")?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    Ok(local::hex(&hash.finalize()))
}

fn calibration_target(hashes: u64, elapsed_ns: u64) -> Result<Hash, String> {
    use siworld_core::pow::Work;
    if hashes == 0 || elapsed_ns == 0 {
        return Err("empty proof-of-work calibration measurement".into());
    }
    let maximum = Work::from_big_endian(&[0xff; 32]);
    let denominator = Work::from(hashes) * Work::from(300_000_000_000u64);
    let target = (maximum * Work::from(elapsed_ns) / denominator)
        .max(Work::one())
        .min(maximum);
    Ok(target.to_big_endian()[32..]
        .try_into()
        .expect("256-bit calibrated target"))
}
/// Bounded initialization-only hash-rate calibration. Resume never recalibrates
/// immutable network work rules, and no timer substitutes for proof of work.
pub fn calibrate() -> Result<(u64, Hash, u64), String> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| "OS entropy unavailable for calibration")?;
    let started = Instant::now();
    let mut hashes = 0u64;
    while hashes < 4096 && (hashes < 8 || started.elapsed() < Duration::from_millis(250)) {
        std::hint::black_box(siworld_core::pow::pow_hash(&seed, hashes, POW_ITERATIONS));
        hashes += 1;
    }
    let ns = started
        .elapsed()
        .as_nanos()
        .try_into()
        .map_err(|_| "calibration elapsed range")?;
    Ok((
        wall_ms()? / 1000,
        calibration_target(hashes, ns)?,
        POW_ITERATIONS,
    ))
}
fn check_workers(rayon: Option<&str>, hiding: Option<&str>) -> Result<(), String> {
    if rayon != Some("4") || hiding != Some("2") {
        return Err("continuous production requires RAYON_NUM_THREADS=4 and SIWORLD_COMPOSITION_HIDING_WORKERS=2".into());
    }
    Ok(())
}

struct Control {
    directory: PathBuf,
    identity: RunIdentity,
    status: Mutex<Status>,
    clock: Mutex<ClockGuard>,
    sequence: AtomicU64,
    failed: AtomicBool,
    shutdown: AtomicBool,
    #[cfg_attr(not(feature = "native-p2p"), allow(dead_code))]
    private_miner_view: bool,
}
impl Control {
    fn sequence(&self) -> Result<u64, String> {
        self.sequence
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .map_err(|_| "service export sequence exhausted".into())
    }
    fn checked_wall(&self) -> Result<u64, String> {
        let mut clock = self
            .clock
            .lock()
            .map_err(|_| "service clock lock poisoned")?;
        let wall = wall_ms()?;
        let elapsed = {
            let status = self
                .status
                .lock()
                .map_err(|_| "service status lock poisoned")?;
            elapsed_ms(status.started, Instant::now())
        };
        clock.observe(wall, elapsed)?;
        Ok(wall)
    }
    fn export(&self) -> Result<Value, String> {
        self.checked_wall()?;
        let status = self
            .status
            .lock()
            .map_err(|_| "service status lock poisoned")?;
        let value = status.to_json(&self.identity, Instant::now(), self.sequence()?)?;
        atomic_json(&self.directory.join(STATUS_FILE), &value)?;
        Ok(value)
    }
    fn event(&self, event: &'static str) -> Result<(), String> {
        let status = self
            .status
            .lock()
            .map_err(|_| "service status lock poisoned")?;
        let value = json!({"schema_version":1,"run_id":self.identity.run_id,"sequence":self.sequence()?,"event":event,"height":status.height,"tip":local::hex(&status.tip),"elapsed_monotonic_ms":elapsed_ms(status.started,Instant::now()),"error_code":status.error_code});
        let path = self.directory.join("service-events.jsonl");
        let _budget =
            crate::storage_budget::auxiliary_write(&path, json_bytes(&value)?.len() as u64, false)?;
        let mut file = match new_file(&path) {
            Ok(file) => file,
            Err(_) => checked_file(&path, true, u64::MAX)?,
        };
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::End(0))
            .map_err(|_| "service event append unavailable")?;
        file.write_all(&json_bytes(&value)?)
            .and_then(|_| file.sync_all())
            .map_err(|_| "service event durability failed")?;
        sync_directory(&self.directory)
    }
    fn phase(&self, phase: &'static str) -> Result<(), String> {
        {
            let mut status = self
                .status
                .lock()
                .map_err(|_| "service status lock poisoned")?;
            status.phase = phase;
            if phase == "stopping" && status.observation_stopped.is_none() {
                status.observation_stopped = Some(Instant::now());
            }
            if matches!(phase, "replaying" | "committing" | "stopping") {
                status.state_available = false;
            }
        }
        self.event("phase_changed")
    }
    fn state(&self, state: &State) -> Result<(), String> {
        self.status
            .lock()
            .map_err(|_| "service status lock poisoned")?
            .state(state);
        Ok(())
    }
    fn progress(&self) -> Result<(), String> {
        self.status
            .lock()
            .map_err(|_| "service status lock poisoned")?
            .progress()
    }
    fn stop(&self) -> Result<bool, String> {
        if self.failed.load(Ordering::SeqCst) {
            return Err("service exporter or clock failed".into());
        }
        stop_requested(&self.directory, &self.identity.run_id)
    }
    fn fail(&self, code: &'static str) {
        self.failed.store(true, Ordering::SeqCst);
        if let Ok(mut status) = self.status.lock() {
            status.phase = "error";
            if status.observation_stopped.is_none() {
                status.observation_stopped = Some(Instant::now());
            }
            status.error_code = Some(code);
        }
    }
}
fn exporter(control: Arc<Control>) {
    while !control.shutdown.load(Ordering::SeqCst) {
        if control.export().is_err() {
            control.fail("observation_export_failed");
            break;
        }
        std::thread::park_timeout(EXPORT_INTERVAL);
    }
}
fn verify_rewards(directory: &Path, store: &Store, control: &Control) -> Result<(), String> {
    if store.has_local_reward_index()? {
        control.progress()?;
        store.verify_local_rewards()?;
        return control.progress();
    }
    // Legacy isolated histories predate the local ownership index. Preserve
    // their strict all-block receipt requirement without inferring remote work.
    for height in 1..=store.state().height {
        let block = store.block(height)?;
        let id = block.id()?;
        let secret = local::read_reward(directory, &id)?;
        producer::validate_reward_secret(&block, &secret)?;
        control.progress()?;
    }
    Ok(())
}
fn refill(
    state: &State,
    prover: &NativeProver,
    verifier: &NativeVerifier,
    pool: &mut Pool,
    control: &Control,
    target: usize,
) -> Result<bool, String> {
    pool.prune(state)?;
    while pool.len() < target {
        if control.stop()? {
            return Ok(false);
        }
        let value = producer::prepare_padding(state, prover)?;
        pool.insert(state, value, verifier)?;
        control.progress()?;
    }
    Ok(true)
}
/// Real nonce search. The full canonical proof-bearing body is seeded once per
/// timestamp change; every iteration hashes the cached seed and nonce only.
fn mine(
    block: &mut crate::wire::Block,
    state: &State,
    control: &Control,
    done: &AtomicBool,
) -> Result<bool, String> {
    mine_guarded(block, state, control, done, None)
}
fn mine_guarded(
    block: &mut crate::wire::Block,
    state: &State,
    control: &Control,
    done: &AtomicBool,
    cancellation: Option<&AtomicBool>,
) -> Result<bool, String> {
    let result = (|| {
        let mut seed = block.pow_seed()?;
        let mut since_progress = 0u64;
        let mut progress_at = Instant::now();
        loop {
            if cancellation.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Ok(false);
            }
            let work = siworld_core::pow::pow_hash(&seed, block.nonce, state.config.pow_iterations);
            since_progress = since_progress
                .checked_add(1)
                .ok_or("proof-of-work progress exhausted")?;
            let found = siworld_core::pow::meets_target(&work, &block.target);
            if found || progress_at.elapsed() >= Duration::from_millis(500) {
                {
                    let mut status = control
                        .status
                        .lock()
                        .map_err(|_| "service status lock poisoned")?;
                    status.pow_attempts = status
                        .pow_attempts
                        .checked_add(since_progress)
                        .ok_or("proof-of-work counter exhausted")?;
                    status.progress()?;
                }
                since_progress = 0;
                progress_at = Instant::now();
                if control.stop()? {
                    return Ok(false);
                }
                let timestamp = control.checked_wall()? / 1000;
                if found {
                    return Ok(true);
                }
                if timestamp > block.timestamp {
                    block.timestamp = timestamp.max(
                        state
                            .median_time_past()
                            .checked_add(1)
                            .ok_or("timestamp exhausted")?,
                    );
                    seed = block.pow_seed()?;
                }
            }
            block.nonce = block
                .nonce
                .checked_add(1)
                .ok_or("proof-of-work nonce exhausted")?;
        }
    })();
    done.store(true, Ordering::SeqCst);
    result
}
fn continuous(directory: &Path, control: &Control) -> Result<(), String> {
    let config = local::load(directory)?;
    if config.fund_allocation.is_none() {
        return Err(
            "explicit genesis-bound fund wallet allocation is required before production".into(),
        );
    }
    let _settings = crate::mining::load(directory, config.network)?;
    if config.fixture {
        return Err(
            "continuous production rejects fixture work rules; initialize a new ASERT network"
                .into(),
        );
    }
    let verifier = NativeVerifier::new()?;
    control.phase("replaying")?;
    let mut store =
        Store::resume_existing(directory.join("chain.redb"), config.clone(), &verifier)?;
    configure_storage_startup(&mut store)?;
    verify_rewards(directory, &store, control)?;
    let mut node = crate::runtime::Node::new(store, NativeVerifier::new()?);
    control.state(node.state())?;
    control.phase("preparing")?;
    let prover = NativeProver::new()?;
    let mut pool = Pool::new(config.network);
    if refill(
        node.state(),
        &prover,
        &verifier,
        &mut pool,
        control,
        MIN_READY,
    )? {
        {
            let mut status = control
                .status
                .lock()
                .map_err(|_| "service status lock poisoned")?;
            status.observation_started = Some(Instant::now());
            status.progress()?;
        }
        loop {
            if node.store().storage_role()?.is_some() {
                node.maintain_storage(control.checked_wall()? / 1000, true)?;
                control
                    .status
                    .lock()
                    .map_err(|_| "storage status unavailable")?
                    .storage_metrics = node.store().storage_metrics().ok();
            }
            if control.stop()? {
                break;
            }
            control.phase("refilling")?;
            if !refill(
                node.state(),
                &prover,
                &verifier,
                &mut pool,
                control,
                MIN_READY,
            )? {
                break;
            }
            let positions = pool.take(node.state(), MIN_READY)?;
            let timestamp = (control.checked_wall()? / 1000).max(
                node.state()
                    .median_time_past()
                    .checked_add(1)
                    .ok_or("timestamp exhausted")?,
            );
            // Snapshot the explicit preference once. Later changes apply only to
            // the next candidate, never to this proof or ongoing work search.
            let settings = crate::mining::load(directory, config.network)?;
            let permit = node
                .begin_production()
                .map_err(|_| "production preparation state unavailable")?;
            let mut produced =
                producer::assemble(node.state(), &prover, positions, timestamp, &settings)?;
            if control.stop()? {
                break;
            }
            control.phase("mining")?;
            let done = AtomicBool::new(false);
            let mined = std::thread::scope(|scope| {
                let block = &mut produced.block;
                let state = node.state();
                let done_ref = &done;
                let worker = scope.spawn(move || mine(block, state, control, done_ref));
                // Proof generation runs ahead during real work search. A single
                // resident prover owns its data; independent admission is serial.
                let fill_result = (|| {
                    while pool.len() < MAX_ENTRIES
                        && pool.can_grow()
                        && !done.load(Ordering::SeqCst)
                    {
                        if control.stop()? {
                            break;
                        }
                        let value = producer::prepare_padding(state, &prover)?;
                        pool.insert(state, value, &verifier)?;
                        control.progress()?;
                    }
                    Ok::<(), String>(())
                })();
                if fill_result.is_err() {
                    control.fail("private_queue_failed");
                }
                let mined = worker
                    .join()
                    .map_err(|_| "proof-of-work worker panicked".to_owned())?;
                fill_result?;
                mined
            })?;
            if !mined || control.stop()? {
                break;
            }
            control.phase("committing")?;
            let prepared = node
                .bind_produced(permit, produced)
                .map_err(|_| "completed production no longer matches the node state")?;
            // The same owner writes durable recovery evidence, indexes local
            // ownership and commits the fully verified canonical transition.
            node.commit_produced(prepared)
                .map_err(|_| "native production receipt or canonical commit rejected")?;
            control.state(node.state())?;
            control.progress()?;
            control.event("block_accepted")?;
            pool.prune(node.state())?;
        }
    }
    control.phase("stopping")?;
    let expected = (
        node.state().height,
        node.state().tip,
        node.state().fingerprint(),
        node.state().cumulative_work,
    );
    drop(node);
    // Check the durable commit and every receipt without repeating historical
    // proofs. The explicit offline check retains independent proof auditing.
    let replayed = Store::resume_existing(directory.join("chain.redb"), config, &verifier)?;
    verify_rewards(directory, &replayed, control)?;
    let actual = (
        replayed.state().height,
        replayed.state().tip,
        replayed.state().fingerprint(),
        replayed.state().cumulative_work,
    );
    if actual != expected {
        return Err("graceful-stop replay changed the accepted state".into());
    }
    control.state(replayed.state())?;
    control.phase("stopped")?;
    control.event("service_stopped")
}

/// Run until an explicit run-bound graceful stop request or an integrity error.
/// The caller is responsible for launching this on the authorized deployment host.
pub fn run(directory: &Path) -> Result<(), String> {
    let _lease = Lease::acquire(directory)?;
    let config = local::load(directory)?;
    if config.fund_allocation.is_none() {
        return Err(
            "explicit genesis-bound fund wallet allocation is required before production".into(),
        );
    }
    let _settings = crate::mining::load(directory, config.network)?;
    if config.fixture {
        return Err("continuous production requires an ASERT engineering configuration".into());
    }
    let rayon = std::env::var("RAYON_NUM_THREADS").ok();
    let hiding = std::env::var("SIWORLD_COMPOSITION_HIDING_WORKERS").ok();
    check_workers(rayon.as_deref(), hiding.as_deref())?;
    run_controlled(directory, &config, None, false, false, |control| {
        continuous(directory, control)
    })
}

/// Listen only for explicitly pinned engineering peers. Public discovery and
/// public-network activation remain unavailable.
#[cfg(feature = "native-p2p")]
pub fn run_network(directory: &Path, peer_file: &Path) -> Result<(), String> {
    run_network_mode(directory, peer_file, false)
}

/// Local CLI presentation is isolated from the ordinary monitoring export.
#[cfg(feature = "native-p2p")]
pub fn run_cli_miner(directory: &Path, peer_file: &Path) -> Result<(), String> {
    run_network_mode(directory, peer_file, true)
}
#[cfg(feature = "native-p2p")]
fn network_identity_directory(directory: &Path) -> Result<PathBuf, String> {
    recovery_identity_directory(
        directory,
        std::env::var_os("SIWORLD_RECOVERY_TRANSPORT_IDENTITY_DIRECTORY").as_deref(),
    )
}
#[cfg(feature = "native-p2p")]
fn recovery_identity_directory(
    directory: &Path,
    requested: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    let Some(requested) = requested else {
        return Ok(directory.to_owned());
    };
    let requested = Path::new(requested);
    let metadata =
        fs::symlink_metadata(requested).map_err(|_| "recovery transport directory unavailable")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("recovery transport identity requires its own regular directory".into());
    }
    let candidate = requested
        .canonicalize()
        .map_err(|_| "recovery transport directory unavailable")?;
    let expected = directory
        .canonicalize()
        .map_err(|_| "recovery data directory unavailable")?
        .join("transport-identity");
    if candidate != expected {
        return Err(
            "recovery transport identity must use the specimen transport-identity directory".into(),
        );
    }
    Ok(candidate)
}
#[cfg(feature = "native-p2p")]
fn check_recovery_transport(
    recovery: bool,
    mining: bool,
    listening: bool,
    private_miner_view: bool,
) -> Result<(), String> {
    if recovery && (mining || listening || private_miner_view) {
        return Err(
            "recovery transport identity requires outbound-only non-mining configuration".into(),
        );
    }
    Ok(())
}
#[cfg(feature = "native-p2p")]
fn run_network_mode(
    directory: &Path,
    peer_file: &Path,
    private_miner_view: bool,
) -> Result<(), String> {
    let _lease = Lease::acquire(directory)?;
    let config = local::load(directory)?;
    let binding = crate::p2p::Binding::new(&config);
    let recovery = std::env::var_os("SIWORLD_RECOVERY_TRANSPORT_IDENTITY_DIRECTORY").is_some();
    let identity_directory = network_identity_directory(directory)?;
    let identity = crate::identity::NativeIdentity::load(&identity_directory, &binding)
        .map_err(|_| "persistent native identity unavailable")?;
    let local_id = identity
        .descriptor()
        .map_err(|_| "local descriptor unavailable")?
        .fingerprint();
    let peers = network::Configuration::load(directory, peer_file, binding, local_id)?;
    check_recovery_transport(
        recovery,
        peers.mining_enabled(),
        peers.listening_enabled(),
        private_miner_view,
    )?;
    if recovery {
        let storage_identity = crate::identity::NativeIdentity::load(directory, &binding)
            .map_err(|_| "copied storage identity unavailable")?;
        let storage_id = storage_identity
            .descriptor()
            .map_err(|_| "copied storage descriptor unavailable")?
            .fingerprint();
        if storage_id == local_id {
            return Err(
                "recovery transport identity must differ from the copied storage identity".into(),
            );
        }
    }
    if private_miner_view && (!peers.mining_enabled() || peers.listening_enabled()) {
        return Err("CLI miner requires outbound-only mining configuration".into());
    }
    if peers.mining_enabled() {
        if config.fund_allocation.is_none() || config.fixture {
            return Err(
                "network production requires an ASERT configuration and fund allocation".into(),
            );
        }
        crate::mining::load(directory, config.network)?;
        check_workers(
            std::env::var("RAYON_NUM_THREADS").ok().as_deref(),
            std::env::var("SIWORLD_COMPOSITION_HIDING_WORKERS")
                .ok()
                .as_deref(),
        )?;
    }
    let digest = peers.digest().to_owned();
    run_controlled(
        directory,
        &config,
        Some(digest),
        private_miner_view,
        recovery,
        |control| network::continuous(directory, control, peers),
    )
}

fn run_controlled(
    directory: &Path,
    config: &crate::state::Config,
    peer_digest: Option<String>,
    private_miner_view: bool,
    recovery: bool,
    action: impl FnOnce(&Arc<Control>) -> Result<(), String> + Send,
) -> Result<(), String> {
    let binary = std::env::current_exe().map_err(|_| "running binary identity unavailable")?;
    let mut identity = RunIdentity::new(
        config.network,
        sha256_file(&binary, false)?,
        sha256_file(&directory.join("engineering-network.bin"), true)?,
        wall_ms()?,
    )?;
    identity.peer_configuration_sha256 = peer_digest;
    write_run_receipt(directory, &identity)?;
    let status = Status::new(&identity);
    let control = Arc::new(Control {
        directory: directory.to_owned(),
        clock: Mutex::new(ClockGuard::new(identity.started_unix_ms)),
        identity,
        status: Mutex::new(status),
        sequence: AtomicU64::new(0),
        failed: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
        private_miner_view,
    });
    let export_control = Arc::clone(&control);
    let export_thread = std::thread::spawn(move || exporter(export_control));
    let result = (|| {
        let workers = rayon::ThreadPoolBuilder::new()
            .num_threads(if recovery { 1 } else { 4 })
            .thread_name(|index| format!("native-prover-{index}"))
            .build()
            .map_err(|_| "resident prover worker-pool creation failed")?;
        workers.install(|| action(&control))
    })();
    if result.is_err() {
        control.fail("service_operation_failed");
        let _ = control.event("service_error");
    }
    control.shutdown.store(true, Ordering::SeqCst);
    export_thread.thread().unpark();
    if export_thread.join().is_err() {
        control.fail("observation_export_panicked");
        return Err("observation exporter panicked".into());
    }
    // A clock/export failure remains a failed run. Final evidence is written
    // without weakening the monotonic completion or clock guard.
    let result = if control.failed.load(Ordering::SeqCst) && result.is_ok() {
        Err("service observation failed".into())
    } else {
        result
    };
    let final_value = {
        let status = control
            .status
            .lock()
            .map_err(|_| "service status lock poisoned")?;
        status.to_json(&control.identity, Instant::now(), control.sequence()?)?
    };
    atomic_json(&directory.join(STATUS_FILE), &final_value)?;
    write_once(
        &directory
            .join("service-runs")
            .join(&control.identity.run_id)
            .join("final.json"),
        &final_value,
    )?;
    result
}
fn active_run(status: &Value) -> Result<&str, String> {
    let run = status
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or("service status has no run identity")?;
    let phase = status.get("phase").and_then(Value::as_str);
    let active = matches!(
        phase,
        Some(
            "starting"
                | "replaying"
                | "preparing"
                | "refilling"
                | "mining"
                | "pool_waiting"
                | "committing"
                | "networking"
                | "stopping"
        )
    );
    // Only the explicitly enabled production fixture exports this pause.
    #[cfg(feature = "eng2-rehearsal")]
    let active = active || phase == Some("rehearsal_paused");
    if !active {
        return Err("no active service run is exported".into());
    }
    Ok(run)
}
pub fn request_stop(directory: &Path) -> Result<(), String> {
    let status = exported_status(directory)?;
    let run = active_run(&status)?;
    write_stop_request(directory, run)
}

/// Stop only the explicitly identified run. A concurrently replaced status
/// cannot redirect this request to a newer service invocation.
pub fn request_stop_expected(directory: &Path, expected_run_id: &str) -> Result<(), String> {
    stop_path(directory, expected_run_id)?;
    let status = exported_status(directory)?;
    if active_run(&status)? != expected_run_id {
        return Err("exported service run differs from the expected run identity".into());
    }
    // Use the caller's immutable selection even if the export now changes.
    write_stop_request(directory, expected_run_id)
}

/// Independently replay the idle canonical store and authenticate its local
/// reward evidence. Exported service status is never accepted as proof.
pub fn check_offline(directory: &Path) -> Result<Value, String> {
    let _lease = Lease::acquire(directory)?;
    let verifier = NativeVerifier::new()?;
    let store = Store::open_existing(
        directory.join("chain.redb"),
        local::load(directory)?,
        &verifier,
    )?;
    let (checked, scope) = if store.has_local_reward_index()? {
        (store.verify_local_rewards()?, "indexed-local-rewards")
    } else {
        // An unindexed legacy history must authenticate every block receipt.
        // Missing ownership metadata never implies remote production.
        let mut checked = 0u64;
        for height in 1..=store.state().height {
            let block = store.block(height)?;
            let id = block.id()?;
            let secret = local::read_reward(directory, &id)?;
            producer::validate_reward_secret(&block, &secret)?;
            checked += 1;
        }
        (checked, "strict-legacy-rewards")
    };
    let storage = store.storage_metrics()?;
    Ok(json!({
        "schema": 1,
        "height": store.state().height,
        "tip": local::hex(&store.state().tip),
        "state_fingerprint": local::hex(&store.state().fingerprint()),
        "proof_replay_checked": storage["pruned_proof_blocks"].as_u64().unwrap_or(0) == 0,
        "proof_tail_replay_checked": true,
        "local_checkpoint_verified": storage["pruned_proof_blocks"].as_u64().unwrap_or(0) > 0,
        "storage_metrics": storage,
        "local_reward_receipts_checked": checked,
        "validation_scope": scope,
    }))
}

/// Authenticate a previously verified exact-head local restart record while
/// the service is idle. This is deliberately not a historical proof audit.
pub fn restart_check_offline(directory: &Path) -> Result<Value, String> {
    let _lease = Lease::acquire(directory)?;
    let verifier = NativeVerifier::new()?;
    let store = Store::check_restart_existing(
        directory.join("chain.redb"),
        local::load(directory)?,
        &verifier,
    )?;
    let checked = store.verify_local_rewards()?;
    Ok(json!({
        "schema": 1,
        "height": store.state().height,
        "tip": local::hex(&store.state().tip),
        "state_fingerprint": local::hex(&store.state().fingerprint()),
        "cumulative_work": local::hex(&store.state().cumulative_work.to_big_endian()),
        "proof_replay_checked": false,
        "proof_tail_replay_checked": false,
        "authenticated_local_restart_checked": true,
        "local_reward_receipts_checked": checked,
        "validation_scope": "authenticated-local-restart",
    }))
}

/// Expire and compact an idle local-role store from its exact authenticated
/// restart record. Missing or stale records fail without historical replay.
/// This command never qualifies legacy state or changes service-node policy.
pub fn storage_maintain_resume_offline(
    directory: &Path,
    role: crate::storage_policy::Role,
    blocks: u64,
) -> Result<Value, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes epoch")?
        .as_secs();
    let verifier = NativeVerifier::new()?;
    storage_maintain_resume_with_verifier(directory, role, blocks, now, &verifier)
}

fn storage_maintain_resume_with_verifier(
    directory: &Path,
    role: crate::storage_policy::Role,
    blocks: u64,
    now: u64,
    verifier: &impl crate::state::BlockVerifier,
) -> Result<Value, String> {
    if role.serves_historical_proofs() || blocks < crate::storage_policy::MIN_LOCAL_PROOF_BLOCKS {
        return Err(
            "resume maintenance requires miner or ordinary role and at least 24 blocks".into(),
        );
    }
    let _lease = Lease::acquire(directory)?;
    let mut store = Store::check_restart_existing(
        directory.join("chain.redb"),
        local::load(directory)?,
        verifier,
    )?;
    let head = |store: &Store| {
        json!({
            "height": store.state().height,
            "tip": local::hex(&store.state().tip),
            "state_fingerprint": local::hex(&store.state().fingerprint()),
            "cumulative_work": local::hex(&store.state().cumulative_work.to_big_endian()),
        })
    };
    if store
        .storage_role()?
        .is_some_and(crate::storage_policy::Role::serves_historical_proofs)
    {
        return Err("resume maintenance cannot migrate a service-node storage policy".into());
    }
    let before_head = head(&store);
    let before = store.storage_metrics()?;
    let before_rewards = store.verify_local_rewards()?;
    store.configure_storage(role)?;
    store.configure_local_proof_blocks(blocks)?;
    let mut expired = 0u64;
    loop {
        let count = store.expire_proofs(now, true, verifier)?;
        expired = expired
            .checked_add(count)
            .ok_or("expired proof count overflow")?;
        if count == 0 {
            break;
        }
    }
    // The existing compaction audit reconstructs permanent public effects and
    // fully verifies every proof remaining after the local expiry boundary.
    let compacted = store.compact_expired_storage(verifier)?;
    let checked_rewards = store.verify_local_rewards()?;
    let after_head = head(&store);
    if after_head != before_head || checked_rewards != before_rewards {
        return Err(
            "maintained storage state or indexed rewards differ; preserve the store".into(),
        );
    }
    Ok(json!({
        "schema": 1,
        "validation_scope": "authenticated-restart-and-retained-proof-tail",
        "authenticated_restart_only": true,
        "historical_prefix_proof_replay_checked": false,
        "proof_tail_replay_checked": true,
        "permanent_prefix_replay_checked": true,
        "local_reward_receipts_checked": checked_rewards,
        "reward_replay_verified": true,
        "before_head": before_head,
        "after_head": after_head,
        "before": before,
        "after": store.storage_metrics()?,
        "expired_blocks": expired,
        "compacted": compacted,
    }))
}

#[cfg(test)]
mod storage_maintenance_tests;
#[cfg(test)]
mod tests;
