//! Host-only authorization state outside the sandbox-writable workspace.
//!
//! Rust counterpart of `decepticon_core/utils/trusted_state.py`. The approved
//! RoE and the HITL approvals live in a directory that is never mounted into
//! the sandbox. Without a configured location, callers keep the legacy
//! workspace paths.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const DIR_ENV: &str = "DECEPTICON_TRUSTED_STATE_DIR";
const ROOT_ENV: &str = "DECEPTICON_TRUSTED_STATE_ROOT";
const MAX_ROE_BYTES: u64 = 1024 * 1024;

/// Configured locations, captured when the middleware is built.
#[derive(Clone, Debug, Default)]
pub(crate) struct TrustedState {
    /// This engagement's directory. Wins over `root`.
    pub(crate) dir: Option<PathBuf>,
    /// Parent of one directory per engagement.
    pub(crate) root: Option<PathBuf>,
    /// The engagement the launcher bound this process to.
    pub(crate) bound: Option<String>,
}

fn configured_location(path: &Path) -> Result<PathBuf, String> {
    let text = path
        .to_str()
        .ok_or("trusted state location must be valid UTF-8")?
        .trim();
    if !Path::new(text).is_absolute() {
        return Err("trusted state location must be a nonempty absolute path".into());
    }
    Ok(PathBuf::from(text))
}

fn engagement_key(workspace: &str) -> Result<String, String> {
    let normalized = workspace.replace('\\', "/");
    let normalized = normalized.trim_end_matches('/');
    if normalized == "/workspace" {
        return Err("trusted state for /workspace requires DECEPTICON_RUNTIME_ENGAGEMENT".into());
    }
    if let Some(name) = normalized.strip_prefix("/workspace/") {
        return if crate::engagement::valid_label(name) {
            Ok(name.into())
        } else {
            Err("workspace is not a valid engagement binding for trusted state".into())
        };
    }
    let canonical = std::fs::canonicalize(workspace)
        .map_err(|error| format!("engagement workspace cannot be resolved: {error}"))?;
    let text = canonical
        .to_str()
        .ok_or("engagement workspace must be valid UTF-8")?;
    let in_workspace_parent = canonical
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "workspace");
    if in_workspace_parent
        && let Some(name) = canonical.file_name().and_then(|name| name.to_str())
        && crate::engagement::valid_label(name)
    {
        return Ok(name.into());
    }
    Ok(format!("{:x}", Sha256::digest(text.as_bytes())))
}

/// Read a regular file without following a final symlink or blocking on a FIFO.
fn read_regular(path: &Path) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        std::fs::File::from(rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(not(unix))]
    let file = {
        if !std::fs::symlink_metadata(path)?.is_file() {
            return Err(std::io::Error::other("RoE is not a regular file"));
        }
        std::fs::File::open(path)?
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("RoE is not a regular file"));
    }
    let mut raw = Vec::new();
    file.take(MAX_ROE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_ROE_BYTES {
        return Err(std::io::Error::other("RoE exceeds the 1 MiB limit"));
    }
    Ok(raw)
}

impl TrustedState {
    pub(crate) fn from_env() -> Self {
        Self {
            dir: std::env::var_os(DIR_ENV).map(PathBuf::from),
            root: std::env::var_os(ROOT_ENV).map(PathBuf::from),
            bound: crate::engagement::bound_engagement(),
        }
    }

    /// This engagement's trusted directory, or `None` when not configured.
    pub(crate) fn engagement_dir(
        &self,
        workspace: Option<&str>,
    ) -> Result<Option<PathBuf>, String> {
        let dir = self.dir.as_deref().map(configured_location).transpose()?;
        let root = self.root.as_deref().map(configured_location).transpose()?;
        if dir.is_some() {
            return Ok(dir);
        }
        let Some(root) = root else {
            return Ok(None);
        };
        let workspace = workspace
            .filter(|path| !path.is_empty())
            .ok_or("trusted state requires an engagement workspace path")?;
        let key = match self.bound.as_deref().map(str::trim) {
            Some(bound) if !bound.is_empty() => {
                if !crate::engagement::valid_label(bound) {
                    return Err("invalid DECEPTICON_RUNTIME_ENGAGEMENT for trusted state".into());
                }
                bound.to_string()
            }
            _ => engagement_key(workspace)?,
        };
        Ok(Some(root.join(key)))
    }

    /// The approved RoE bytes from `trusted_dir`, once the workspace copy is
    /// proven identical.
    ///
    /// `None` means the engagement has no scope yet: its trusted directory
    /// exists and neither location holds a RoE. Every other gap is an error.
    pub(crate) fn approved_roe(
        trusted_dir: &Path,
        workspace: Option<&str>,
    ) -> Result<Option<Vec<u8>>, String> {
        let workspace = workspace
            .filter(|path| !path.is_empty())
            .ok_or("RoE requires an engagement workspace path")?;
        let trusted = read_regular(&trusted_dir.join("roe.json"));
        let copy = read_regular(&Path::new(workspace).join("plan/roe.json"));
        match (trusted, copy) {
            (Ok(trusted), Ok(copy)) if trusted == copy => Ok(Some(trusted)),
            (Ok(_), Ok(_)) => {
                Err("workspace plan/roe.json differs from the trusted approved RoE".into())
            }
            (Ok(_), Err(error)) => Err(format!(
                "workspace plan/roe.json is missing or unreadable: {error}"
            )),
            (Err(trusted), Err(copy))
                if trusted.kind() == ErrorKind::NotFound
                    && copy.kind() == ErrorKind::NotFound
                    && trusted_dir.is_dir() =>
            {
                Ok(None)
            }
            (Err(error), _) => Err(format!("trusted RoE is missing or unreadable: {error}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rooted(bound: Option<&str>) -> TrustedState {
        TrustedState {
            root: Some("/trusted".into()),
            bound: bound.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn engagement_directory_matches_the_python_key_rules() {
        let resolve = |state: &TrustedState, workspace| state.engagement_dir(workspace);
        assert_eq!(
            resolve(&TrustedState::default(), Some("/workspace")),
            Ok(None)
        );
        assert_eq!(
            resolve(&rooted(Some("acme")), Some("/workspace")),
            Ok(Some("/trusted/acme".into()))
        );
        assert_eq!(
            resolve(&rooted(None), Some("/workspace/acme/")),
            Ok(Some("/trusted/acme".into()))
        );
        for workspace in [
            None,
            Some(""),
            Some("/workspace"),
            Some("/workspace/a/b"),
            Some("/workspace/.."),
        ] {
            assert!(resolve(&rooted(None), workspace).is_err(), "{workspace:?}");
        }
        assert!(resolve(&rooted(Some("../other")), Some("/workspace")).is_err());
        for location in ["", "relative/path"] {
            let state = TrustedState {
                root: Some(location.into()),
                bound: Some("acme".into()),
                ..Default::default()
            };
            assert!(resolve(&state, Some("/workspace")).is_err(), "{location:?}");
        }

        let host = tempfile::tempdir().unwrap();
        let named = host.path().join("workspace/acme");
        std::fs::create_dir_all(&named).unwrap();
        assert_eq!(
            resolve(&rooted(None), named.to_str()),
            Ok(Some("/trusted/acme".into()))
        );
        let canonical = std::fs::canonicalize(host.path()).unwrap();
        let digest = format!(
            "{:x}",
            Sha256::digest(canonical.to_str().unwrap().as_bytes())
        );
        assert_eq!(
            resolve(&rooted(None), host.path().to_str()),
            Ok(Some(Path::new("/trusted").join(digest)))
        );
    }

    #[cfg(unix)]
    #[test]
    fn roe_reads_refuse_symlinks_fifos_and_oversized_files() {
        let host = tempfile::tempdir().unwrap();
        let trusted = host.path().join("trusted");
        let workspace = host.path().join("eng");
        std::fs::create_dir_all(workspace.join("plan")).unwrap();
        std::fs::create_dir(&trusted).unwrap();
        std::fs::write(trusted.join("roe.json"), "{}").unwrap();
        let copy = workspace.join("plan/roe.json");
        let read = || TrustedState::approved_roe(&trusted, workspace.to_str());

        std::os::unix::fs::symlink(trusted.join("roe.json"), &copy).unwrap();
        assert!(read().is_err());
        std::fs::remove_file(&copy).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &copy,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(read().is_err());
        std::fs::remove_file(&copy).unwrap();
        let oversized = vec![b' '; MAX_ROE_BYTES as usize + 1];
        std::fs::write(&copy, &oversized).unwrap();
        std::fs::write(trusted.join("roe.json"), &oversized).unwrap();
        assert!(read().unwrap_err().contains("1 MiB"));
    }
}
