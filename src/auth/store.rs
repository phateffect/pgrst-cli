use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use fs4::fs_std::FileExt;
use rand::{RngCore, rngs::OsRng};

use crate::error::AppError;

use super::token::{CacheKey, CachedToken, StoredToken};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[derive(Clone, Debug)]
pub struct TokenStore {
    root: PathBuf,
}

pub struct CacheLock {
    _file: File,
}

impl TokenStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn read(&self, key: &CacheKey) -> Result<Option<CachedToken>, AppError> {
        let path = self.token_path(key);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(AppError::authentication(format!(
                    "unsafe token cache path {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(storage_error("inspect", &path, error)),
        }
        self.ensure_directories()?;
        let mut file = open_secure(&path, false)?;
        check_file(&file, &path)?;
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)
            .map_err(|error| storage_error("read", &path, error))?;
        let stored: StoredToken = serde_json::from_slice(&contents).map_err(|error| {
            AppError::authentication(format!("invalid token cache {}: {error}", path.display()))
        })?;
        if stored.issuer != key.issuer
            || stored.client_id != key.client_id
            || stored.resource != key.resource
        {
            return Err(AppError::authentication(
                "token cache identity does not match its cache key",
            ));
        }
        Ok(Some(CachedToken::from_stored(stored)))
    }

    pub fn write(&self, key: &CacheKey, token: &CachedToken) -> Result<(), AppError> {
        if token.cache_key() != *key {
            return Err(AppError::internal(
                "refusing to save a token under a different cache key",
            ));
        }
        self.ensure_directories()?;
        let directory = self.root.join("tokens");
        let path = self.token_path(key);
        let random = OsRng.next_u64();
        let temporary = directory.join(format!(".{}.{random:016x}.tmp", key.id()));
        let stored = token.to_stored();
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            secure_options(&mut options);
            let mut file = options
                .open(&temporary)
                .map_err(|error| storage_error("create", &temporary, error))?;
            set_file_permissions(&file)?;
            serde_json::to_writer(&mut file, &stored).map_err(|error| {
                AppError::internal(format!("cannot serialize token cache: {error}"))
            })?;
            file.sync_all()
                .map_err(|error| storage_error("sync", &temporary, error))?;
            std::fs::rename(&temporary, &path)
                .map_err(|error| storage_error("replace", &path, error))?;
            File::open(&directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| storage_error("sync", &directory, error))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    pub fn delete(&self, key: &CacheKey) -> Result<bool, AppError> {
        let path = self.token_path(key);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => Err(
                AppError::authentication(format!("unsafe token cache path {}", path.display())),
            ),
            Ok(_) => {
                std::fs::remove_file(&path)
                    .map_err(|error| storage_error("remove", &path, error))?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(storage_error("inspect", &path, error)),
        }
    }

    pub async fn lock(&self, key: &CacheKey) -> Result<CacheLock, AppError> {
        self.ensure_directories()?;
        let path = self.root.join("locks").join(format!("{}.lock", key.id()));
        let file = tokio::task::spawn_blocking({
            let path = path.clone();
            move || {
                let file = open_secure(&path, true)?;
                check_file(&file, &path)?;
                FileExt::lock_exclusive(&file)
                    .map_err(|error| storage_error("lock", &path, error))?;
                Ok::<File, AppError>(file)
            }
        })
        .await
        .map_err(|error| AppError::internal(format!("token lock task failed: {error}")))??;
        Ok(CacheLock { _file: file })
    }

    fn token_path(&self, key: &CacheKey) -> PathBuf {
        self.root.join("tokens").join(format!("{}.json", key.id()))
    }

    fn ensure_directories(&self) -> Result<(), AppError> {
        ensure_directory(&self.root)?;
        ensure_directory(&self.root.join("tokens"))?;
        ensure_directory(&self.root.join("locks"))?;
        Ok(())
    }
}

fn ensure_directory(path: &Path) -> Result<(), AppError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(AppError::authentication(format!(
                "unsafe credential directory {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path)
                .map_err(|error| storage_error("create directory", path, error))?;
        }
        Err(error) => return Err(storage_error("inspect directory", path, error)),
    }
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| storage_error("secure directory", path, error))?;
    Ok(())
}

fn open_secure(path: &Path, create: bool) -> Result<File, AppError> {
    let mut options = OpenOptions::new();
    options.read(true).write(create).create(create);
    secure_options(&mut options);
    let file = options
        .open(path)
        .map_err(|error| storage_error("open", path, error))?;
    if create {
        set_file_permissions(&file)?;
    }
    Ok(file)
}

#[cfg(unix)]
fn secure_options(options: &mut OpenOptions) {
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    options.mode(0o600);
}

#[cfg(not(unix))]
fn secure_options(_options: &mut OpenOptions) {}

fn check_file(file: &File, path: &Path) -> Result<(), AppError> {
    let metadata = file
        .metadata()
        .map_err(|error| storage_error("inspect", path, error))?;
    if !metadata.is_file() {
        return Err(AppError::authentication(format!(
            "unsafe credential file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if metadata.mode() & 0o777 != 0o600 || metadata.nlink() != 1 {
        return Err(AppError::authentication(format!(
            "credential file {} must have mode 0600 and one link",
            path.display()
        )));
    }
    Ok(())
}

fn set_file_permissions(file: &File) -> Result<(), AppError> {
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|error| AppError::internal(format!("cannot secure credential file: {error}")))?;
    Ok(())
}

fn storage_error(operation: &str, path: &Path, error: std::io::Error) -> AppError {
    AppError::internal(format!(
        "cannot {operation} credential path {}: {error}",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn token(key: &CacheKey) -> CachedToken {
        CachedToken::new(
            key.issuer.clone(),
            key.client_id.clone(),
            key.resource.clone(),
            "access-secret".into(),
            Some("refresh-secret".into()),
            123_456,
            None,
        )
    }

    #[test]
    fn round_trips_token_with_secure_permissions() {
        let temp = TempDir::new().unwrap();
        let store = TokenStore::new(temp.path().join("credentials"));
        let key = CacheKey::new("https://issuer", "client", "resource");
        store.write(&key, &token(&key)).unwrap();
        let loaded = store.read(&key).unwrap().unwrap();
        assert_eq!(loaded.access_token(), "access-secret");
        assert_eq!(loaded.refresh_token(), Some("refresh-secret"));
        assert_eq!(loaded.expires_at, 123_456);
        #[cfg(unix)]
        {
            let root_mode = std::fs::metadata(&store.root).unwrap().mode() & 0o777;
            let file_mode = std::fs::metadata(store.token_path(&key)).unwrap().mode() & 0o777;
            assert_eq!(root_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn delete_is_idempotent() {
        let temp = TempDir::new().unwrap();
        let store = TokenStore::new(temp.path());
        let key = CacheKey::new("https://issuer", "client", "resource");
        store.write(&key, &token(&key)).unwrap();
        assert!(store.delete(&key).unwrap());
        assert!(!store.delete(&key).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_links() {
        let temp = TempDir::new().unwrap();
        let store = TokenStore::new(temp.path());
        let key = CacheKey::new("https://issuer", "client", "resource");
        store.ensure_directories().unwrap();
        let path = store.token_path(&key);
        std::os::unix::fs::symlink(temp.path().join("outside"), &path).unwrap();
        assert!(store.read(&key).is_err());
        assert!(store.delete(&key).is_err());
    }

    #[tokio::test]
    async fn lock_is_per_cache_key() {
        let temp = TempDir::new().unwrap();
        let store = TokenStore::new(temp.path());
        let key = CacheKey::new("https://issuer", "client", "resource");
        let _lock = store.lock(&key).await.unwrap();
        assert!(
            store
                .root
                .join("locks")
                .join(format!("{}.lock", key.id()))
                .exists()
        );
    }
}
