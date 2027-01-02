use crate::util::command_output_timeout;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Returns whether the scanner passed the text, or why it could not decide.
pub(super) fn scan(program: &str, text: &str, timeout: Duration) -> Result<bool, String> {
    let mut tmp = tempfile_txt().map_err(|e| format!("temporary file: {e}"))?;
    tmp.file
        .write_all(text.as_bytes())
        .map_err(|e| format!("temporary file: {e}"))?;
    let mut cmd = Command::new(program);
    cmd.args([
        "detect",
        "--no-git",
        "--source",
        &tmp.path,
        "--exit-code",
        "1",
        "--no-banner",
        "--redact",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    match command_output_timeout(cmd, timeout) {
        Ok(Some(out)) => match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(format!("{program} ended with {}", out.status)),
        },
        Ok(None) => Err(format!("{program} timed out after {}s", timeout.as_secs())),
        Err(e) => Err(format!("cannot run {program}: {e}")),
    }
}

/// A temporary file that only its owner can read, deleted on drop.
struct TmpTxt {
    file: std::fs::File,
    path: String,
}

impl Drop for TmpTxt {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Creates an empty temporary file.
fn tempfile_txt() -> std::io::Result<TmpTxt> {
    let mut path = std::env::temp_dir();
    let unique = format!(
        "nuvek-scrub-{}-{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    path.push(unique);
    let file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    Ok(TmpTxt {
        file,
        path: path.to_string_lossy().into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scanner that is missing or broken gives a reason that omits the text.
    #[test]
    fn unavailable_scanner_is_not_a_finding() {
        let text = "plain sentence";
        let limit = Duration::from_secs(10);
        let missing = scan("/nonexistent/scanner", text, limit).unwrap_err();
        assert!(missing.contains("cannot run"), "{missing}");
        let broken = scan("ls", text, limit).unwrap_err();
        assert!(broken.contains("ended with"), "{broken}");
        assert!(!missing.contains(text) && !broken.contains(text));
    }

    /// Exit codes 0 and 1 are the scanner's two verdicts.
    #[test]
    fn scanner_verdicts_follow_the_exit_code() {
        let limit = Duration::from_secs(10);
        assert_eq!(scan("true", "x", limit), Ok(true));
        assert_eq!(scan("false", "x", limit), Ok(false));
    }
}
