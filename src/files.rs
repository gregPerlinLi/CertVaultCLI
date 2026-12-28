//! Writing files that must never be half written or readable by others.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::error::{Error, Result};

pub const SECRET: u32 = 0o600;
pub const PUBLIC: u32 = 0o644;

/// Replaces a file in one step. The mode is set before anything is written to it (Unix).
pub fn write(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    write_owned(path, content, mode, None)
}

/// With another owner, as user and group
pub fn write_owned(path: &Path, content: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<()> {
    let at = |e: std::io::Error| Error::from(e).context(path.display());
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir).map_err(at)?;
    // Created with 0600
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(at)?;
    set_mode(file.as_file(), mode).map_err(at)?;
    file.write_all(content).map_err(at)?;
    #[cfg(unix)]
    if let Some((user, group)) = owner {
        std::os::unix::fs::fchown(file.as_file(), Some(user), Some(group)).map_err(at)?;
        // Changing the owner may clear bits of the mode
        set_mode(file.as_file(), mode).map_err(at)?;
    }
    #[cfg(not(unix))]
    let _ = owner;
    file.as_file().sync_all().map_err(at)?;
    file.persist(path).map_err(|e| at(e.error))?;
    Ok(())
}

/// A directory only its owner can enter, for credentials
pub fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|e| Error::from(e).context(path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(file: &File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &File, _: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_a_file_with_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/key.pem");
        write(&path, b"old", PUBLIC).unwrap();
        write(&path, b"new", SECRET).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1, "no temporary file is left");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, SECRET);
        }
    }
}
