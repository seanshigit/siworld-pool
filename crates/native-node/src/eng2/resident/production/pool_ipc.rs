//! Owner-local, bounded mining job and solution mailbox.

use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use rustix::io::Errno;
use serde::Deserialize;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::{Duration, SystemTime};

const JOB: &str = "job.json";
const JOB_TEMP: &str = ".job-writing";
const SOLUTION: &str = "solution.json";
const SOLUTION_TEMP: &str = ".solution-reading";
const MAX_SOLUTION_BYTES: u64 = 1024;

pub(super) struct PoolIpc(File);

pub(super) struct PoolJob<'a> {
    ipc: &'a PoolIpc,
    id: String,
    file: File,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Solution {
    job_id: String,
    nonce: String,
}

impl PoolIpc {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::other("pool mailbox path must be absolute"));
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut directory = open("/", flags, Mode::empty())?;
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => (),
                Component::Normal(name) => {
                    directory = openat(&directory, name, flags, Mode::empty())?;
                }
                _ => {
                    return Err(io::Error::other(
                        "pool mailbox path must omit parent components",
                    ));
                }
            }
        }
        let mailbox = Self(File::from(directory));
        mailbox.check_private()?;
        mailbox
            .0
            .try_lock()
            .map_err(|_| io::Error::other("pool mailbox already in use or unavailable"))?;
        for name in [JOB, JOB_TEMP, SOLUTION, SOLUTION_TEMP] {
            mailbox.remove(name)?;
        }
        Ok(mailbox)
    }

    fn check_private(&self) -> io::Result<()> {
        let metadata = self.0.metadata()?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o777 != 0o700
        {
            return Err(io::Error::other(
                "pool mailbox must be an owner-private directory",
            ));
        }
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match unlinkat(&self.0, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn publish(&mut self, value: &serde_json::Value) -> io::Result<PoolJob<'_>> {
        self.check_private()?;
        let id = value["id"]
            .as_str()
            .ok_or_else(|| io::Error::other("pool job ID missing"))?;
        let mut file = File::from(openat(
            &self.0,
            JOB_TEMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        file.write_all(&serde_json::to_vec(value)?)?;
        renameat(&self.0, JOB_TEMP, &self.0, JOB)?;
        Ok(PoolJob {
            ipc: self,
            id: id.into(),
            file,
        })
    }
}

impl PoolJob<'_> {
    pub(super) fn take_nonce(&self) -> io::Result<Option<u64>> {
        self.ipc.check_private()?;
        let now = SystemTime::now();
        let modified = self.file.metadata()?.modified()?;
        if now
            .duration_since(modified)
            .map_or(true, |age| age >= Duration::from_secs(10))
        {
            self.file.set_modified(now)?;
        }
        // Claim the file first so a writer replacing solution.json cannot lose its next submission.
        match renameat(&self.ipc.0, SOLUTION, &self.ipc.0, SOLUTION_TEMP) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let solution = self.read_nonce();
        self.ipc.remove(SOLUTION_TEMP)?;
        solution
    }

    fn read_nonce(&self) -> io::Result<Option<u64>> {
        let file = match openat(
            &self.ipc.0,
            SOLUTION_TEMP,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(file) => File::from(file),
            Err(Errno::LOOP | Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.mode() & 0o777 != 0o600
            || metadata.len() > MAX_SOLUTION_BYTES
        {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.take(MAX_SOLUTION_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SOLUTION_BYTES {
            return Ok(None);
        }
        let Ok(solution) = serde_json::from_slice::<Solution>(&bytes) else {
            return Ok(None);
        };
        if solution.job_id != self.id
            || solution.nonce.len() != 16
            || !solution
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Ok(None);
        }
        Ok(u64::from_str_radix(&solution.nonce, 16).ok())
    }
}

impl Drop for PoolJob<'_> {
    fn drop(&mut self) {
        let _ = self.ipc.remove(JOB);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};
    use std::path::PathBuf;

    struct Directory(PathBuf);
    impl Directory {
        fn new(mode: u32) -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(crate::local::hex(&random));
            DirBuilder::new().mode(mode).create(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const JOB_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn submit(directory: &Directory, bytes: &[u8]) {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(directory.0.join("solution.json"))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn pool_ipc_rejects_nonprivate_directories() {
        use std::os::unix::fs::PermissionsExt;
        let directory = Directory::new(0o700);
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(PoolIpc::open(&directory.0).is_err());
    }

    #[test]
    fn pool_ipc_rejects_symlinked_ancestors() {
        let directory = Directory::new(0o700);
        let alias = directory.0.join("alias");
        symlink(&directory.0, &alias).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(directory.0.join("mailbox"))
            .unwrap();
        assert!(PoolIpc::open(&alias.join("mailbox")).is_err());
    }

    #[test]
    fn pool_ipc_publishes_and_withdraws_current_job() {
        let directory = Directory::new(0o700);
        let mut ipc = PoolIpc::open(&directory.0).unwrap();
        let data = serde_json::json!({"id": JOB_ID});
        let job = ipc.publish(&data).unwrap();
        let path = directory.0.join("job.json");
        assert_eq!(fs::read(&path).unwrap(), serde_json::to_vec(&data).unwrap());
        drop(job);
        assert!(!path.exists());
    }

    #[test]
    fn pool_ipc_refreshes_the_live_job_without_changing_its_contents() {
        let directory = Directory::new(0o700);
        let mut ipc = PoolIpc::open(&directory.0).unwrap();
        let data = serde_json::json!({"id": JOB_ID});
        let job = ipc.publish(&data).unwrap();
        let path = directory.0.join("job.json");
        let past = SystemTime::now() - Duration::from_secs(30);
        File::open(&path).unwrap().set_modified(past).unwrap();
        assert_eq!(job.take_nonce().unwrap(), None);
        assert!(fs::metadata(&path).unwrap().modified().unwrap() > past + Duration::from_secs(15));
        assert_eq!(fs::read(&path).unwrap(), serde_json::to_vec(&data).unwrap());
    }

    #[test]
    fn pool_ipc_consumes_only_a_current_canonical_nonce() {
        let directory = Directory::new(0o700);
        let mut ipc = PoolIpc::open(&directory.0).unwrap();
        let job = ipc.publish(&serde_json::json!({"id": JOB_ID})).unwrap();
        submit(
            &directory,
            br#"{"job_id":"stale","nonce":"0000000000000001"}"#,
        );
        assert_eq!(job.take_nonce().unwrap(), None);
        submit(
            &directory,
            format!("{{\"job_id\":\"{JOB_ID}\",\"nonce\":\"0123456789ABCDEF\"}}").as_bytes(),
        );
        assert_eq!(job.take_nonce().unwrap(), None);
        submit(
            &directory,
            format!("{{\"job_id\":\"{JOB_ID}\",\"nonce\":\"0123456789abcdef\"}}").as_bytes(),
        );
        assert_eq!(job.take_nonce().unwrap(), Some(0x0123456789abcdef));
        assert_eq!(job.take_nonce().unwrap(), None);
    }

    #[test]
    fn pool_ipc_rejects_linked_and_oversized_solutions() {
        let directory = Directory::new(0o700);
        let mut ipc = PoolIpc::open(&directory.0).unwrap();
        let job = ipc.publish(&serde_json::json!({"id": JOB_ID})).unwrap();
        let evidence = directory.0.join("evidence");
        fs::write(&evidence, b"keep me").unwrap();
        symlink(&evidence, directory.0.join("solution.json")).unwrap();
        assert_eq!(job.take_nonce().unwrap(), None);
        assert_eq!(fs::read(evidence).unwrap(), b"keep me");
        submit(&directory, &[0; 1025]);
        assert_eq!(job.take_nonce().unwrap(), None);
    }
}
