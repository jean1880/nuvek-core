#[cfg(windows)]
use regex::Regex;
use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::LazyLock;

#[cfg(unix)]
pub(super) const DRIVE_PATTERN: &str = "";
#[cfg(windows)]
pub(super) const DRIVE_PATTERN: &str = r"(?:/[?.]{1,2}/UNC|(?:/mnt|/cygdrive)?/[a-z])?";

#[cfg(windows)]
static DRIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^/(?:[?.]{1,2}/UNC|(?:(?:[?.]{1,2}|mnt|cygdrive)/)?[a-z]:?)(?:/|$)")
        .expect("DRIVE_RE is a valid compile-time constant")
});

#[cfg(windows)]
static FOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:%|!|\$(?:env:)?|\$\{(?:env:)?)(appdata|localappdata|programdata|allusersprofile)[%!}]?/",
    )
    .expect("FOLDER_RE is a valid compile-time constant")
});

#[cfg(windows)]
static DOT_BEFORE_SLASH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([^/.\s])\./").expect("DOT_BEFORE_SLASH_RE is a valid compile-time constant")
});

#[cfg(windows)]
static DOTS_AT_END_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([^/.\s])[. ]*\.($|[^\w./*?-])")
        .expect("DOTS_AT_END_RE is a valid compile-time constant")
});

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

/// Returns the other spellings of a text in which to look for surfaces.
#[cfg(unix)]
pub(super) fn spellings(_text: &str) -> Vec<String> {
    Vec::new()
}

/// Returns the text with `/` as its only separator, and its form after each step in which Windows resolves a path.
#[cfg(windows)]
pub(super) fn spellings(text: &str) -> Vec<String> {
    let slashed = with_slashes(text);
    let folders = FOLDER_RE.replace_all(&slashed, |found: &regex::Captures| {
        match found[1].to_ascii_lowercase().as_str() {
            "appdata" => "/AppData/Roaming/",
            "localappdata" => "/AppData/Local/",
            _ => "/ProgramData/",
        }
    });
    let mut forms = Vec::new();
    for form in [slashed.as_str(), &folders] {
        let inner = DOT_BEFORE_SLASH_RE.replace_all(form, "${1}/");
        let ends = DOTS_AT_END_RE.replace_all(&inner, "${1}${2}");
        for form in [form, &inner, &ends] {
            add_new(&mut forms, form);
        }
    }
    forms
}

/// Adds a form of a path or text unless it is already in the list.
#[cfg(windows)]
fn add_new(forms: &mut Vec<String>, form: &str) {
    if !forms.iter().any(|known| known == form) {
        forms.push(form.to_owned());
    }
}

/// Returns the text with one `/` for each run of separators.
#[cfg(windows)]
fn with_slashes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let separator = matches!(c, '/' | '\\');
        if !separator {
            out.push(c);
        } else if !out.ends_with('/') {
            out.push('/');
        }
    }
    out
}

/// Returns the paths to look for when a surfaces file has this entry.
#[cfg(unix)]
pub(super) fn entry_paths(entry: &str) -> Vec<String> {
    vec![entry.to_owned()]
}

/// Returns the paths to look for when a surfaces file has this entry, first the one without a drive or ignored dots.
#[cfg(windows)]
pub(super) fn entry_paths(entry: &str) -> Vec<String> {
    let slashed = with_slashes(entry);
    let inner = DOT_BEFORE_SLASH_RE.replace_all(&slashed, "${1}/");
    let end = inner.trim_end_matches(['.', ' ']);
    let trimmed = if end.ends_with('/') { &inner } else { end };
    let mut paths = Vec::new();
    for path in [trimmed, &inner, &slashed] {
        add_new(&mut paths, &DRIVE_RE.replace(path, "/"));
        add_new(&mut paths, path);
    }
    paths
}

/// Returns the home directory as the path of an entry spells it.
#[cfg(unix)]
pub(super) fn entry_homes(home: Option<&Path>) -> Vec<String> {
    let home = home.and_then(Path::to_str).map(str::to_owned);
    home.into_iter().collect()
}

/// Returns the home directory and `USERPROFILE` as the paths of entries spell them.
#[cfg(windows)]
pub(super) fn entry_homes(home: Option<&Path>) -> Vec<String> {
    let profile = super::path_var("USERPROFILE").filter(|home| home.is_absolute());
    let homes = home.map(Path::to_owned).into_iter().chain(profile);
    homes
        .filter_map(|home| {
            entry_paths(&format!("/{}", home.to_str()?))
                .into_iter()
                .next()
        })
        .collect()
}

/// Returns the part of a path below a home directory.
#[cfg(unix)]
pub(super) fn below<'a>(path: &'a str, home: &str) -> Option<&'a str> {
    path.strip_prefix(home)?.strip_prefix('/')
}

/// Returns the part of a path below a home directory, whatever the case of the letters.
#[cfg(windows)]
pub(super) fn below<'a>(path: &'a str, home: &str) -> Option<&'a str> {
    home.split('/').try_fold(path, |rest, folder| {
        let (first, rest) = rest.split_once('/')?;
        (first.to_lowercase() == folder.to_lowercase()).then_some(rest)
    })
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
            let below = entry_homes(Some(&home)).remove(0);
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

    #[test]
    fn built_in_surfaces_are_found_despite_ignored_dots_and_separators() {
        let missed: Vec<_> = [
            r"type C:\Users\someone\.ssh.\id_rsa",
            r"type C:\Users\someone\.aws.\credentials",
            r"type C:\Users\someone\\.docker\\config.json.",
            r"type C:/Users/someone/.kube//config",
            r"type C:\stack\prod.env.",
            r#"type "C:\stack\prod.env. .""#,
            r"type \\?\C:\Users\someone\.aws\credentials",
            r"type \\.\c:\Users\someone\.pgpass",
        ]
        .into_iter()
        .filter(|hit| !touches_secret_surface(hit))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for miss in [r"cd ..\aws.\credentials", r"type C:\src\process.env.HOME"] {
            assert!(!touches_secret_surface(miss), "{miss}");
        }
    }

    #[test]
    fn an_entry_is_found_in_every_windows_spelling_of_its_path() {
        const CASES: &[(&str, &[&str])] = &[
            (
                "//server/share/vault/unc",
                &[
                    r"type \\server\share\vault\unc",
                    r"type \\SERVER\Share\vault\unc",
                    r#"{"path":"\\\\server\\share\\vault\\unc"}"#,
                    r"type \\?\UNC\server\share\vault\unc",
                    r"type \\.\unc\server\share\vault\unc",
                    "cat //server/share/vault/unc",
                ],
            ),
            (
                "//?/UNC/server/share/long-unc",
                &[r"type \\server\share\long-unc"],
            ),
            (
                "/users/someone/.app/folded",
                &[
                    r"type ~\.app\folded",
                    r"type %USERPROFILE%\.app\folded",
                    r"type $env:USERPROFILE\.app\folded",
                    r"type c:\USERS\SOMEONE\.app\folded",
                ],
            ),
            ("/C:/Users/Someone/.app/drive", &[r"type ~\.app\drive"]),
            ("/c/Users/Someone/.app/shell", &[r"type ~\.app\shell"]),
            ("/Profiles/me/.app/second", &[r"type ~\.app\second"]),
            (
                "/ProgramData/app/plain",
                &[
                    r"type C:\ProgramData\app\plain",
                    r"type d:/ProgramData\app/plain",
                    r"type C:\ProgramData\\app\plain",
                    "type C:/ProgramData//app/plain",
                    r"type C:\ProgramData.\app\plain.",
                    r"type \\?\C:\ProgramData\app\plain",
                    r"type \\.\C:\ProgramData\app\plain",
                    r"type \\server\c$\ProgramData\app\plain",
                    "cat /c/ProgramData/app/plain",
                    "cat /mnt/c/ProgramData/app/plain",
                    "cat /cygdrive/c/ProgramData/app/plain",
                    r"type %ProgramData%\app\plain",
                    r"type $env:ProgramData\app\plain",
                    r"type ${env:ProgramData}\app\plain",
                ],
            ),
            (
                r"/ProgramData\app//mixed.",
                &[r"type C:\ProgramData\app\mixed"],
            ),
            (
                "/C:/ProgramData/app/lettered",
                &[r"type D:\ProgramData\app\lettered"],
            ),
            (
                "//?/C:/ProgramData/app/long",
                &[r"type C:\ProgramData\app\long"],
            ),
            (
                "~/AppData/Roaming/app/roaming",
                &[
                    r"type %APPDATA%\app\roaming",
                    r"type $env:AppData\app\roaming",
                ],
            ),
            (
                "/vault./%APPDATA%/dotted",
                &[
                    r"Get-Content 'C:\vault.\%APPDATA%\dotted'",
                    r"Get-Content 'C:\vault\%APPDATA%\dotted'",
                ],
            ),
            (
                "/vault/%APPDATA%/literal",
                &[r"Get-Content 'C:\vault.\%APPDATA%\literal'"],
            ),
            (
                "/ProgramData/My. Files/inner",
                &[
                    r"type 'C:\ProgramData.\My. Files\inner'",
                    r"type '%ProgramData%\My. Files\inner'",
                ],
            ),
            (
                "/ProgramData/app/The. End",
                &[r"type '%ProgramData%\app.\The. End'"],
            ),
            (
                "~/AppData/Local/app/local",
                &[r"type %LocalAppData%\app\local"],
            ),
        ];
        let name = "scrub::system::tests::an_entry_is_found_in_every_windows_spelling_of_its_path";
        crate::test_isolation::isolated(name, || {
            let file = std::env::temp_dir().join(format!("nuvek-entries-{}", std::process::id()));
            let entries: String = CASES.iter().map(|(e, _)| format!("'{e}',")).collect();
            std::fs::write(&file, format!("surfaces = [{entries}]")).unwrap();
            std::env::set_var(SURFACES_FILE_ENV, &file);
            std::env::set_var("HOME", r"C:\Users\Someone");
            std::env::set_var("USERPROFILE", r"D:\profiles\Me\");
            assert!(extra_secret_surfaces([r"%APPDATA%/own\."]).unwrap());
            let report = init();
            std::fs::remove_file(&file).unwrap();
            assert_eq!(report.unwrap().entries, CASES.len());
            let hits = CASES.iter().flat_map(|(_, hits)| *hits);
            let missed: Vec<_> = hits.filter(|hit| !touches_secret_surface(hit)).collect();
            assert!(missed.is_empty(), "{missed:#?}");
            assert!(touches_secret_surface(r"type %APPDATA%\own."));
            for miss in [
                r"type \\server\share\vault\uncle",
                r"type C:\Users\Someone2\app\folded",
                r"type C:\other\ProgramData\app\plain",
                r"type %APPDATA%\app\local",
            ] {
                assert!(!touches_secret_surface(miss), "{miss}");
            }
        });
    }

    #[test]
    fn an_entry_that_names_only_a_drive_is_refused() {
        let name = "scrub::system::tests::an_entry_that_names_only_a_drive_is_refused";
        crate::test_isolation::isolated(name, || {
            let file = std::env::temp_dir().join(format!("nuvek-drive-{}", std::process::id()));
            std::env::set_var(SURFACES_FILE_ENV, &file);
            for entry in ["/C:", "/C:/", "//?/C:/", r"/C:\*"] {
                std::fs::write(&file, format!("surfaces = ['{entry}']")).unwrap();
                let refused = matches!(init(), Err(ScrubConfigError::InvalidEntry { .. }));
                assert!(refused, "{entry}");
            }
            std::fs::remove_file(&file).unwrap();
        });
    }
}
