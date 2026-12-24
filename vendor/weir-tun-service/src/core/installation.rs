use crate::core::runtime_generation::approved_core_copy;
use crate::core::trusted_core_location::require_trusted_core_location;
use crate::core::{
    desired::{load_active_owner, load_owner_desired_state},
    manager::core_status_snapshot,
    paths::service_paths,
};
use crate::{CoreAvailability, CoreInspection, CoreRequirement, InstallationStatus, ProtocolInfo};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

pub(super) async fn inspect(
    requirements: &[CoreRequirement],
    include_service_digest: bool,
) -> anyhow::Result<InstallationStatus> {
    anyhow::ensure!(
        requirements.len() <= 2,
        "at most two cores can be inspected"
    );
    let recovering = match load_active_owner().await? {
        Some(owner) => {
            load_owner_desired_state(&owner.owner_key)
                .await?
                .core_should_be_running
        }
        None => false,
    };
    let core_busy = recovering
        || core_status_snapshot().core_pid.is_some()
        || crate::execution::CoreExecutionGuard::is_held()?;
    let hash_permit = hash_permit(
        include_service_digest
            || requirements
                .iter()
                .any(|required| required.sha256.is_some()),
    )?;
    let requirements = requirements.to_vec();
    tokio::task::spawn_blocking(move || {
        let _hash_permit = hash_permit;
        let directory = service_paths()?.core_dir();
        let cores = requirements
            .iter()
            .map(|required| {
                let availability = inspect_core(&directory, required);
                CoreInspection {
                    name: required.name.clone(),
                    availability,
                }
            })
            .collect();
        Ok(InstallationStatus {
            service_sha256: if include_service_digest {
                inspection_digest(&std::env::current_exe()?)?
            } else {
                String::new()
            },
            protocol: ProtocolInfo::current(),
            cores,
            core_busy,
        })
    })
    .await?
}

fn inspect_core(directory: &Path, required: &CoreRequirement) -> CoreAvailability {
    let allowed = [
        format!("weir-mihomo{}", std::env::consts::EXE_SUFFIX),
        format!("weir-mihomo-alpha{}", std::env::consts::EXE_SUFFIX),
    ];
    if !allowed.contains(&required.name) {
        return CoreAvailability::Rejected {
            reason: "unsupported core name".into(),
        };
    }
    let requested = directory.join(&required.name);
    if matches!(std::fs::symlink_metadata(&requested), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return CoreAvailability::Missing;
    }
    let result = (|| -> anyhow::Result<CoreAvailability> {
        let approved = approved_core_copy(directory, &requested)?;
        require_trusted_core_location(&approved)?;
        if let Some(expected) = &required.sha256 {
            anyhow::ensure!(
                expected.len() == 64 && expected.bytes().all(|c| c.is_ascii_hexdigit()),
                "invalid SHA-256"
            );
            if inspection_digest(&approved)? != expected.to_ascii_lowercase() {
                return Ok(CoreAvailability::DigestMismatch);
            }
        }
        Ok(CoreAvailability::Ready)
    })();
    result.unwrap_or_else(|error| CoreAvailability::Rejected {
        reason: error.to_string(),
    })
}

// A cancelled inspection must not release capacity while its blocking hash is
// still running. Keep the permit in the worker and reject duplicate work rather
// than queue unbounded hashes from raw IPC clients.
static HASH_INSPECTION: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

fn hash_permit(required: bool) -> anyhow::Result<Option<tokio::sync::SemaphorePermit<'static>>> {
    if required {
        Ok(Some(HASH_INSPECTION.try_acquire().map_err(|_| {
            anyhow::anyhow!("installation hash inspection is busy")
        })?))
    } else {
        Ok(None)
    }
}

fn installation_digest(path: &Path) -> anyhow::Result<String> {
    crate::management::sha256_file(path)
}

// Unauthenticated installation inspection must not repeatedly hash large files
// as LocalSystem. The cache is read-only and keyed by metadata plus file
// identity where available; explicit installer verification still hashes bytes.
const MAX_INSPECTION_CACHE_ENTRIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DigestStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    change_time: (i64, i64),
    #[cfg(windows)]
    created: u64,
    #[cfg(windows)]
    last_write: u64,
    #[cfg(windows)]
    identity: Option<(u32, u64)>,
}

impl DigestStamp {
    fn is_cacheable(&self) -> bool {
        self.modified.is_some()
    }
}

#[derive(Debug, Clone)]
struct CachedDigest {
    stamp: DigestStamp,
    digest: String,
}

#[derive(Debug, Default)]
struct DigestCache {
    entries: BTreeMap<PathBuf, CachedDigest>,
}

fn digest_cache() -> &'static Mutex<DigestCache> {
    static CACHE: OnceLock<Mutex<DigestCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(DigestCache::default()))
}

fn digest_stamp(path: &Path) -> anyhow::Result<DigestStamp> {
    let metadata = std::fs::metadata(path)?;
    let stamp = DigestStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        change_time: (metadata.ctime(), metadata.ctime_nsec()),
        #[cfg(windows)]
        created: metadata.creation_time(),
        #[cfg(windows)]
        last_write: metadata.last_write_time(),
        #[cfg(windows)]
        identity: windows_file_identity(path),
    };
    Ok(stamp)
}

#[cfg(windows)]
fn windows_file_identity(path: &Path) -> Option<(u32, u64)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let file = std::fs::File::open(path).ok()?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return None;
    }
    let index =
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow);
    Some((information.dwVolumeSerialNumber, index))
}

fn lookup_cached_digest(path: &Path, stamp: &DigestStamp) -> Option<String> {
    if !stamp.is_cacheable() {
        return None;
    }
    let cache = digest_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cache
        .entries
        .get(path)
        .filter(|entry| entry.stamp == *stamp)
        .map(|entry| entry.digest.clone())
}

fn store_cached_digest(path: &Path, stamp: DigestStamp, digest: String) {
    if !stamp.is_cacheable() {
        return;
    }
    let mut cache = digest_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if cache.entries.len() >= MAX_INSPECTION_CACHE_ENTRIES
        && !cache.entries.contains_key(path)
        && let Some(oldest) = cache.entries.keys().next().cloned()
    {
        cache.entries.remove(&oldest);
    }
    cache
        .entries
        .insert(path.to_path_buf(), CachedDigest { stamp, digest });
}

fn inspection_digest(path: &Path) -> anyhow::Result<String> {
    let before = digest_stamp(path)?;
    if let Some(digest) = lookup_cached_digest(path, &before) {
        return Ok(digest);
    }
    let digest = installation_digest(path)?;
    if let Ok(after) = digest_stamp(path)
        && after == before
    {
        store_cached_digest(path, before, digest.clone());
    }
    Ok(digest)
}

#[cfg(test)]
fn cached_inspection_digest(path: &Path) -> Option<String> {
    let stamp = digest_stamp(path).ok()?;
    lookup_cached_digest(path, &stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_hashes_are_rejected_without_blocking_lightweight_inspection() -> anyhow::Result<()>
    {
        let permit = hash_permit(true)?;
        assert!(hash_permit(true).is_err());
        assert!(hash_permit(false)?.is_none());
        drop(permit);
        assert!(hash_permit(true)?.is_some());
        Ok(())
    }

    #[test]
    fn installation_hash_observes_replacement_and_same_length_edits() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("service-digest-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("artifact");
        std::fs::write(&path, b"first")?;
        let first = installation_digest(&path)?;
        assert_eq!(first, installation_digest(&path)?);
        let modified = std::fs::metadata(&path)?.modified()?;
        std::fs::write(&path, b"other")?;
        std::fs::File::options()
            .write(true)
            .open(&path)?
            .set_times(std::fs::FileTimes::new().set_modified(modified))?;
        let second = installation_digest(&path)?;
        assert_ne!(first, second);
        let replacement = dir.join("replacement");
        std::fs::write(&replacement, b"third")?;
        std::fs::rename(&replacement, &path)?;
        assert_ne!(second, installation_digest(&path)?);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn inspection_digest_cache_reuses_metadata_and_invalidates_on_change() -> anyhow::Result<()> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "service-inspection-cache-{}-{timestamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("artifact");
        std::fs::write(&path, b"first")?;

        let first_stamp = digest_stamp(&path)?;
        let first = inspection_digest(&path)?;
        assert_eq!(
            cached_inspection_digest(&path).as_deref(),
            Some(first.as_str()),
            "unchanged metadata must populate the inspection digest cache"
        );
        assert_eq!(first, inspection_digest(&path)?);

        let modified = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&path)?
            .set_times(std::fs::FileTimes::new().set_modified(modified))?;
        let modified_stamp = digest_stamp(&path)?;
        assert_ne!(
            first_stamp, modified_stamp,
            "fixture metadata change must be observable"
        );
        let same_bytes = inspection_digest(&path)?;
        assert_eq!(first, same_bytes);
        assert_eq!(
            cached_inspection_digest(&path).as_deref(),
            Some(same_bytes.as_str()),
            "changed metadata must refresh the cached stamp"
        );

        let replacement = dir.join("replacement");
        std::fs::write(&replacement, b"other")?;
        let replacement_modified =
            std::time::SystemTime::now() + std::time::Duration::from_secs(120);
        std::fs::File::options()
            .write(true)
            .open(&replacement)?
            .set_times(std::fs::FileTimes::new().set_modified(replacement_modified))?;
        std::fs::remove_file(&path)?;
        std::fs::rename(&replacement, &path)?;
        let replaced = inspection_digest(&path)?;
        assert_ne!(
            first, replaced,
            "replacement must invalidate the digest cache"
        );
        assert_eq!(
            cached_inspection_digest(&path).as_deref(),
            Some(replaced.as_str()),
            "replacement must refresh the cached digest"
        );

        std::fs::write(&path, b"third-longer")?;
        let longer = inspection_digest(&path)?;
        assert_ne!(
            replaced, longer,
            "size changes must invalidate the digest cache"
        );
        assert_eq!(
            cached_inspection_digest(&path).as_deref(),
            Some(longer.as_str()),
            "size changes must refresh the cached digest"
        );

        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
