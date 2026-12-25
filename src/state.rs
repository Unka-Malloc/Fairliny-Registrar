//! Process-local state-root resolution and owner-only file publication.
//!
//! The state root is small by design: it carries only the currently published
//! discovery document. Credential material inside that document is issued and
//! validated through `credential-lease`; this module provides the filesystem
//! boundary that keeps the publication private to the operating-system user.

use anyhow::{Result, anyhow};
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::RwLock,
};

/// The environment variable naming the state root when no explicit override
/// is installed.
pub const STATE_ROOT_ENV: &str = "FLR_HOME";

static STATE_ROOT_OVERRIDE: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Install the process-local state-root override. The serving entry installs
/// it once before any path resolves; lifecycle forwards it to the child it
/// spawns as `--home` so both processes resolve the same root.
pub fn set_state_root_override(path: PathBuf) {
    if let Ok(mut guard) = STATE_ROOT_OVERRIDE.write() {
        *guard = Some(path);
    }
}

/// The installed override, if any — the lifecycle spawner forwards it.
pub fn state_root_override() -> Option<PathBuf> {
    STATE_ROOT_OVERRIDE
        .read()
        .ok()
        .and_then(|guard| guard.clone())
}

/// Serializes tests that install the process-global state-root override.
#[cfg(test)]
pub(crate) static STATE_ROOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Remove the override again after a test.
#[cfg(test)]
pub(crate) fn clear_state_root_override() {
    if let Ok(mut guard) = STATE_ROOT_OVERRIDE.write() {
        *guard = None;
    }
}

fn resolved_state_root() -> Result<PathBuf> {
    if let Some(override_path) = state_root_override() {
        return Ok(override_path);
    }
    if let Some(path) = env::var_os(STATE_ROOT_ENV)
        .and_then(|value| value.into_string().ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
    {
        return Ok(PathBuf::from(path));
    }
    platform_default_root().ok_or_else(|| anyhow!("mcp_state_unavailable"))
}

#[cfg(target_os = "macos")]
fn platform_default_root() -> Option<PathBuf> {
    env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("flr")
    })
}

#[cfg(target_os = "windows")]
fn platform_default_root() -> Option<PathBuf> {
    ["APPDATA", "LOCALAPPDATA"]
        .iter()
        .copied()
        .find_map(env::var_os)
        .map(|root| PathBuf::from(root).join("flr"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_default_root() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_DATA_HOME") {
        let xdg = PathBuf::from(xdg);
        if xdg.is_absolute() {
            return Some(xdg.join("flr"));
        }
    }
    env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share").join("flr"))
}

#[cfg(not(any(unix, target_os = "windows")))]
fn platform_default_root() -> Option<PathBuf> {
    None
}

fn canonical(path: PathBuf) -> PathBuf {
    path.canonicalize().unwrap_or(path)
}

/// The writer path: the resolved state root, canonicalized when it exists.
pub fn state_root() -> Result<PathBuf> {
    resolved_state_root().map(canonical)
}

/// The reader path. Resolving it never creates anything.
pub fn state_root_read_only() -> Result<PathBuf> {
    resolved_state_root().map(canonical)
}

fn reject_links(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(anyhow!("mcp_state_unsafe"));
            }
            Ok(metadata) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err(anyhow!("mcp_state_unsafe"));
                    }
                }
                #[cfg(not(windows))]
                let _ = metadata;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(anyhow!("mcp_state_unsafe")),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_owner_only(path: &Path, directory: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || (if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        })
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(anyhow!("mcp_state_unsafe"));
    }
    Ok(())
}

#[cfg(windows)]
fn validate_owner_only(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || metadata.is_dir() != directory {
        return Err(anyhow!("mcp_state_unsafe"));
    }
    windows_acl::validate(path)
}

#[cfg(not(any(unix, windows)))]
fn validate_owner_only(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || metadata.is_dir() != directory {
        return Err(anyhow!("mcp_state_unsafe"));
    }
    Ok(())
}

/// Create the directory when needed and enforce the platform's owner-only
/// permissions: a 0700 directory on Unix, a protected current-user DACL on
/// Windows.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    reject_links(path)?;
    if !path.exists() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    windows_acl::harden(path)?;
    validate_owner_only(path, true)
}

/// Read an existing owner-only text file, returning `None` when absent.
pub fn read_existing_private_text_bounded(path: &Path, limit: usize) -> Result<Option<String>> {
    reject_links(path)?;
    if !path.exists() {
        return Ok(None);
    }
    validate_owner_only(path, false)?;
    if let Some(parent) = path.parent() {
        validate_owner_only(parent, true)?;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        let named = fs::symlink_metadata(path)?;
        if !opened.is_file()
            || opened.uid() != unsafe { libc::geteuid() }
            || opened.mode() & 0o077 != 0
            || opened.dev() != named.dev()
            || opened.ino() != named.ino()
        {
            return Err(anyhow!("mcp_state_unsafe"));
        }
    }
    let metadata = file.metadata()?;
    if metadata.len() > limit as u64 {
        return Err(anyhow!("mcp_state_unsafe"));
    }
    let mut text = String::new();
    file.take(limit as u64 + 1).read_to_string(&mut text)?;
    if text.len() > limit {
        return Err(anyhow!("mcp_state_unsafe"));
    }
    Ok(Some(text))
}

/// Atomically publish owner-only text. The temporary file is created private
/// before any bytes are written and the rename is the only publication edge.
pub fn atomic_write_private_text_bounded(path: &Path, text: &str, limit: usize) -> Result<()> {
    if text.len() > limit {
        return Err(anyhow!("mcp_state_unsafe"));
    }
    reject_links(path)?;
    let Some(parent) = path.parent() else {
        return Err(anyhow!("mcp_state_unsafe"));
    };
    ensure_private_dir(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("discovery"),
        uuid::Uuid::new_v4().simple()
    ));
    let write = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temporary)?;
        #[cfg(windows)]
        windows_acl::harden(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&temporary, path)?;
        validate_owner_only(path, false)
    })();
    if write.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write
}

#[cfg(windows)]
#[derive(Clone, Copy, Default)]
struct AcePolicy {
    access_allowed: bool,
    current_user: bool,
    full_control: bool,
    private_flags: bool,
}

#[cfg(windows)]
fn owner_only(owner_is_user: bool, protected: bool, entries: &[AcePolicy]) -> bool {
    owner_is_user
        && protected
        && matches!(entries, [entry] if entry.access_allowed
            && entry.current_user && entry.full_control && entry.private_flags)
}

#[cfg(windows)]
mod windows_acl {
    use super::{AcePolicy, owner_only};
    use anyhow::{Result, anyhow};
    use std::{
        ffi::c_void,
        fs,
        mem::{offset_of, size_of},
        os::windows::{ffi::OsStrExt, fs::MetadataExt},
        path::Path,
        ptr::{addr_of, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, LocalFree},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAceEx,
            Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW},
            CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid,
            GetSecurityDescriptorControl, GetTokenInformation, InitializeAcl, IsValidAcl,
            IsValidSid, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT},
        System::{
            SystemServices::ACCESS_ALLOWED_ACE_TYPE,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    fn unsafe_state() -> anyhow::Error {
        anyhow!("mcp_state_unsafe")
    }

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: this handle was returned by OpenProcessToken and is owned here.
            unsafe { CloseHandle(self.0) };
        }
    }

    // Word storage gives TOKEN_USER and its SID the alignment required by Win32.
    struct CurrentUser(Vec<usize>);
    impl CurrentUser {
        fn query() -> Result<Self> {
            // SAFETY: query the required byte count first, then supply aligned
            // storage of that size; the token handle stays live until both calls end.
            unsafe {
                let mut token = null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                    return Err(unsafe_state());
                }
                let token = Token(token);
                let mut needed = 0;
                if GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) != 0
                    || GetLastError() != ERROR_INSUFFICIENT_BUFFER
                    || needed < size_of::<TOKEN_USER>() as u32
                {
                    return Err(unsafe_state());
                }
                let mut user = Self(vec![0; (needed as usize).div_ceil(size_of::<usize>())]);
                if GetTokenInformation(
                    token.0,
                    TokenUser,
                    user.0.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                ) == 0
                    || IsValidSid(user.sid()) == 0
                {
                    return Err(unsafe_state());
                }
                Ok(user)
            }
        }

        fn sid(&self) -> PSID {
            // SAFETY: GetTokenInformation initialized this aligned TOKEN_USER buffer;
            // its embedded SID remains alive for the lifetime of this allocation.
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    struct Descriptor {
        storage: PSECURITY_DESCRIPTOR,
        owner: PSID,
        dacl: *mut ACL,
    }
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: GetNamedSecurityInfoW allocates this buffer with LocalAlloc.
            unsafe { LocalFree(self.storage) };
        }
    }
    impl Descriptor {
        fn query(path: &[u16]) -> Result<Self> {
            let mut descriptor = Self {
                storage: null_mut(),
                owner: null_mut(),
                dacl: null_mut(),
            };
            // SAFETY: the path is NUL-terminated and every output pointer is valid.
            let status = unsafe {
                GetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut descriptor.owner,
                    null_mut(),
                    &mut descriptor.dacl,
                    null_mut(),
                    &mut descriptor.storage,
                )
            };
            if status != 0 || descriptor.storage.is_null() {
                return Err(unsafe_state());
            }
            Ok(descriptor)
        }

        fn owned_by(&self, user: &CurrentUser) -> bool {
            // SAFETY: non-null owner points into the live OS descriptor allocation.
            !self.owner.is_null()
                && unsafe { IsValidSid(self.owner) != 0 && EqualSid(self.owner, user.sid()) != 0 }
        }

        fn validate(&self, user: &CurrentUser, directory: bool) -> Result<()> {
            // SAFETY: the descriptor comes from Win32 and lives through this call.
            // IsValidAcl and GetAce validate the ACL before entry fields are read.
            unsafe {
                let mut control = 0;
                let mut revision = 0;
                if self.dacl.is_null()
                    || IsValidAcl(self.dacl) == 0
                    || GetSecurityDescriptorControl(self.storage, &mut control, &mut revision) == 0
                    || (*self.dacl).AceCount != 1
                {
                    return Err(unsafe_state());
                }
                let mut raw: *mut c_void = null_mut();
                if GetAce(self.dacl, 0, &mut raw) == 0 || raw.is_null() {
                    return Err(unsafe_state());
                }
                let header = &*raw.cast::<ACE_HEADER>();
                let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                if header.AceType as u32 != ACCESS_ALLOWED_ACE_TYPE
                    || (header.AceSize as usize) < sid_offset + 8
                {
                    return Err(unsafe_state());
                }
                let entry = &*raw.cast::<ACCESS_ALLOWED_ACE>();
                let sid = addr_of!(entry.SidStart).cast_mut().cast::<c_void>();
                // A SID has an 8-byte header followed by its u32 subauthorities.
                // Bound the variable-length SID before asking Win32 to inspect it.
                let sid_bytes = 8 + 4 * *sid.cast::<u8>().add(1) as usize;
                if sid_offset + sid_bytes > header.AceSize as usize || IsValidSid(sid) == 0 {
                    return Err(unsafe_state());
                }
                let entry = AcePolicy {
                    access_allowed: true,
                    current_user: EqualSid(sid, user.sid()) != 0,
                    full_control: entry.Mask == FILE_ALL_ACCESS,
                    private_flags: header.AceFlags as u32 == inheritance(directory),
                };
                if !owner_only(
                    self.owned_by(user),
                    control & SE_DACL_PROTECTED != 0,
                    &[entry],
                ) {
                    return Err(unsafe_state());
                }
                Ok(())
            }
        }
    }

    fn inheritance(directory: bool) -> u32 {
        if directory {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            0
        }
    }

    fn checked_path(path: &Path) -> Result<(Vec<u16>, bool)> {
        let metadata = fs::symlink_metadata(path).map_err(|_| unsafe_state())?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !(metadata.is_file() || metadata.is_dir())
        {
            return Err(unsafe_state());
        }
        let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(unsafe_state());
        }
        wide.push(0);
        Ok((wide, metadata.is_dir()))
    }

    pub(crate) fn validate(path: &Path) -> Result<()> {
        let (path, directory) = checked_path(path)?;
        let user = CurrentUser::query()?;
        Descriptor::query(&path)?.validate(&user, directory)
    }

    /// Call after creating an empty file and before writing any secret bytes.
    pub(crate) fn harden(path: &Path) -> Result<()> {
        let (path, directory) = checked_path(path)?;
        let user = CurrentUser::query()?;
        if !Descriptor::query(&path)?.owned_by(&user) {
            return Err(unsafe_state());
        }
        // SAFETY: the SID was validated when the token buffer was loaded. The
        // aligned ACL allocation includes its header, one ACE and the complete SID.
        unsafe {
            let bytes = size_of::<ACL>()
                + offset_of!(ACCESS_ALLOWED_ACE, SidStart)
                + GetLengthSid(user.sid()) as usize;
            let mut storage = vec![0u32; bytes.div_ceil(size_of::<u32>())];
            let acl = storage.as_mut_ptr().cast::<ACL>();
            if InitializeAcl(acl, bytes as u32, ACL_REVISION) == 0
                || AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    inheritance(directory),
                    FILE_ALL_ACCESS,
                    user.sid(),
                ) == 0
                || SetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    acl,
                    null_mut(),
                ) != 0
            {
                return Err(unsafe_state());
            }
        }
        Descriptor::query(&path)?.validate(&user, directory)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn reader_resolves_a_symlinked_state_root_like_the_writer() {
        let _guard = STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let base = env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("flr-reader-root-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&base).unwrap();
        let link = base.with_file_name(format!(
            "{}-link",
            base.file_name().unwrap().to_string_lossy()
        ));
        symlink(&base, &link).unwrap();
        let root = link.join("state");
        fs::create_dir(&root).unwrap();

        set_state_root_override(root.clone());
        let writer = state_root().unwrap();
        let reader = state_root_read_only().unwrap();
        let expected = root.canonicalize().unwrap();
        clear_state_root_override();
        fs::remove_dir_all(&base).unwrap();
        fs::remove_file(&link).unwrap();

        assert_eq!(reader, writer);
        assert_eq!(reader, expected);
    }

    #[test]
    fn discovery_rejects_public_permissions_and_symlink_substitution() {
        let root = env::temp_dir().join(format!("flr-private-fixture-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let private = root.join("private");
        ensure_private_dir(&private).unwrap();
        let file = private.join("fixture.json");
        atomic_write_private_text_bounded(&file, "synthetic", 32).unwrap();
        assert_eq!(
            read_existing_private_text_bounded(&file, 32)
                .unwrap()
                .as_deref(),
            Some("synthetic")
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_existing_private_text_bounded(&file, 32).is_err());
        fs::remove_file(&file).unwrap();
        let other = root.join("other");
        fs::write(&other, "synthetic").unwrap();
        symlink(&other, &file).unwrap();
        assert!(read_existing_private_text_bounded(&file, 32).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
