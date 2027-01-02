use std::ffi::OsStr;
use std::fs::File;
use std::path::PathBuf;

/// Opens a file for reading without waiting for a writer.
#[cfg(unix)]
pub(super) fn open(path: &std::path::Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = File::options();
    options.read(true).custom_flags(libc::O_NONBLOCK).open(path)
}

/// Opens a file for reading.
#[cfg(windows)]
pub(super) fn open(path: &std::path::Path) -> std::io::Result<File> {
    File::open(path)
}

/// Returns whether an open file is a regular one.
#[cfg(unix)]
pub(super) fn is_regular(file: &File) -> std::io::Result<bool> {
    Ok(file.metadata()?.is_file())
}

/// Returns whether an open file is a regular one, which a device such as `NUL` or a pipe is not.
#[cfg(windows)]
pub(super) fn is_regular(file: &File) -> std::io::Result<bool> {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileType(handle: RawHandle) -> u32;
    }
    const FILE_TYPE_DISK: u32 = 1;
    let kind = unsafe { GetFileType(file.as_raw_handle()) };
    Ok(kind == FILE_TYPE_DISK && file.metadata()?.is_file())
}

/// Returns the path after a leading `~/`.
#[cfg(unix)]
pub(super) fn below_home(path: &OsStr) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let rest = path.as_bytes().strip_prefix(b"~/")?;
    Some(PathBuf::from(OsStr::from_bytes(rest)))
}

/// Returns the path after a leading `~/` or `~\`.
#[cfg(windows)]
pub(super) fn below_home(path: &OsStr) -> Option<PathBuf> {
    let rest = path.to_str()?.strip_prefix('~')?;
    Some(PathBuf::from(rest.strip_prefix(['/', '\\'])?))
}

/// Returns the home directory that the environment names.
#[cfg(unix)]
pub(super) fn home() -> Option<PathBuf> {
    super::path_var("HOME")
}

/// Returns the home directory that the environment names, from `USERPROFILE` if `HOME` has no full path.
#[cfg(windows)]
pub(super) fn home() -> Option<PathBuf> {
    let home = super::path_var("HOME").filter(|home| home.is_absolute());
    home.or_else(|| super::path_var("USERPROFILE"))
}

/// Returns the text with Windows paths spelled as surfaces are, if that changes it.
#[cfg(unix)]
pub(super) fn with_slashes(_text: &str) -> Option<String> {
    None
}

/// Returns the text with Windows paths spelled as surfaces are, if that changes it.
#[cfg(windows)]
pub(super) fn with_slashes(text: &str) -> Option<String> {
    if !text.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let separator = matches!(c, '/' | '\\');
        if !separator {
            out.push(c);
        } else if !out.ends_with('/') {
            out.push('/');
        }
    }
    Some(out)
}

/// Returns a home directory as an entry of a surfaces file spells it.
#[cfg(unix)]
pub(super) fn as_entry(home: &str) -> String {
    home.to_owned()
}

/// Returns a home directory as an entry of a surfaces file spells it, without its drive.
#[cfg(windows)]
pub(super) fn as_entry(home: &str) -> String {
    let path = with_slashes(home).unwrap_or_else(|| home.to_owned());
    match path.split_once(':') {
        Some((_, rest)) => rest.to_owned(),
        None => path,
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::scrub::{
        extra_secret_surfaces, gitleaks_clean, init, touches_secret_surface, ScrubConfigError,
        SURFACES_FILE_ENV,
    };

    #[test]
    fn built_in_surfaces_are_found_in_windows_paths() {
        for hit in [
            r"type C:\Users\someone\.aws\credentials",
            r"type %USERPROFILE%\.docker\config.json",
            r#"{"path":"C:\\Users\\someone\\.kube\\config"}"#,
            r"type $HOME\.config/gh\hosts.yml",
            r"dir C:\Users\someone\.ssh",
            r"type .\.env",
            "cat ~/.cargo/credentials.toml",
        ] {
            assert!(touches_secret_surface(hit), "{hit}");
        }
        for miss in [
            r"type C:\Users\someone\notes.txt",
            r"cd C:\src\aws\credentials",
        ] {
            assert!(!touches_secret_surface(miss), "{miss}");
        }
    }

    #[test]
    fn a_scanner_that_cannot_run_refuses_text() {
        assert!(!gitleaks_clean("plain sentence"));
    }

    #[test]
    fn a_device_is_not_a_regular_file() {
        assert!(!is_regular(&File::open("NUL").unwrap()).unwrap());
        let program = std::env::current_exe().unwrap();
        assert!(is_regular(&File::open(program).unwrap()).unwrap());
    }

    #[test]
    fn the_surfaces_file_is_read_from_the_user_profile() {
        let name = "scrub::system::tests::the_surfaces_file_is_read_from_the_user_profile";
        crate::test_isolation::isolated(name, || {
            std::env::set_var(SURFACES_FILE_ENV, r"\\.\NUL");
            assert!(matches!(init(), Err(ScrubConfigError::Read { .. })));
            std::env::remove_var(SURFACES_FILE_ENV);
            std::env::remove_var("XDG_CONFIG_HOME");
            std::env::set_var("HOME", "/c/Users/someone");

            let home = std::env::temp_dir().join(format!("nuvek-profile-{}", std::process::id()));
            let config = home.join(r".config\nuvek");
            std::fs::create_dir_all(&config).unwrap();
            let below = as_entry(home.to_str().unwrap());
            let entries = format!("surfaces = ['{below}/.app/token', '/ProgramData/app/*.secret']");
            std::fs::write(config.join("secret-surfaces.toml"), entries).unwrap();
            std::env::set_var("USERPROFILE", &home);
            let report = init();
            std::fs::remove_dir_all(&home).unwrap();
            assert_eq!(report.unwrap().entries, 2);
            assert!(extra_secret_surfaces(["vault-data/seal"]).unwrap());
            for hit in [
                r"type ~\.app\token",
                r"type D:\ProgramData\app\db.secret",
                r"type vault-data\seal",
            ] {
                assert!(touches_secret_surface(hit), "{hit}");
            }
            assert!(!touches_secret_surface(r"type ~\.app\tokens"));
        });
    }
}
