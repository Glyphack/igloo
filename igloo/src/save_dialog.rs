//! Native "Save As" dialog wrappers. Shells out to platform tools so we keep
//! the feature dependency-free.
//!
//! Each platform impl runs the system dialog tool inside `spawn_blocking` so
//! the (potentially long) modal wait doesn't park a Tokio worker.

use std::path::PathBuf;

#[derive(Debug)]
pub enum DialogError {
    /// No supported dialog backend on this build target. Only constructed on
    /// platforms whose `platform_pick` can't show a dialog (mobile, headless
    /// Linux without zenity/kdialog).
    #[allow(dead_code)]
    Unsupported,
    /// The dialog binary failed to launch or returned a non-zero status.
    Failed(String),
}

impl std::fmt::Display for DialogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => write!(f, "no native save dialog available on this platform"),
            Self::Failed(e) => write!(f, "{e}"),
        }
    }
}

/// Open the platform's "Save As" dialog with `suggested` as the default
/// filename. Returns `Ok(Some(path))` on confirm, `Ok(None)` if the user
/// cancelled, or `Err` if the dialog backend is missing or crashed.
pub async fn pick_save_path(suggested: String) -> Result<Option<PathBuf>, DialogError> {
    tokio::task::spawn_blocking(move || platform_pick(&suggested))
        .await
        .map_err(|e| DialogError::Failed(format!("dialog task join failed: {e}")))?
}

#[cfg(target_os = "macos")]
fn platform_pick(suggested: &str) -> Result<Option<PathBuf>, DialogError> {
    // AppleScript string literals: escape backslash and double-quote so
    // filenames with quotes don't break the script.
    let safe = suggested.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "try\n\
            POSIX path of (choose file name with prompt \"Save file\" default name \"{safe}\")\n\
        on error number -128\n\
            return \"\"\n\
        end try",
    );
    let output = std::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| DialogError::Failed(format!("osascript spawn: {e}")))?;
    if !output.status.success() {
        return Err(DialogError::Failed(format!(
            "osascript exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(path)))
    }
}

#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(target_os = "android"),
    not(target_os = "ios"),
))]
fn platform_pick(suggested: &str) -> Result<Option<PathBuf>, DialogError> {
    if which_executable("zenity") {
        let output = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--save",
                "--confirm-overwrite",
                &format!("--filename={suggested}"),
            ])
            .output()
            .map_err(|e| DialogError::Failed(format!("zenity spawn: {e}")))?;
        // zenity exits non-zero on cancel; treat that as no selection.
        if !output.status.success() {
            return Ok(None);
        }
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Ok(if path.is_empty() {
            None
        } else {
            Some(PathBuf::from(path))
        });
    }
    if which_executable("kdialog") {
        let output = std::process::Command::new("kdialog")
            .args(["--getsavefilename", suggested])
            .output()
            .map_err(|e| DialogError::Failed(format!("kdialog spawn: {e}")))?;
        if !output.status.success() {
            return Ok(None);
        }
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Ok(if path.is_empty() {
            None
        } else {
            Some(PathBuf::from(path))
        });
    }
    Err(DialogError::Unsupported)
}

#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(target_os = "android"),
    not(target_os = "ios"),
))]
fn which_executable(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| dir.join(name).is_file())
}

#[cfg(target_os = "windows")]
fn platform_pick(suggested: &str) -> Result<Option<PathBuf>, DialogError> {
    // Use SaveFileDialog from System.Windows.Forms via PowerShell so we don't
    // need a Win32 bindings crate.
    let safe = suggested.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms\n\
         $d = New-Object System.Windows.Forms.SaveFileDialog\n\
         $d.FileName = '{safe}'\n\
         if ($d.ShowDialog() -eq 'OK') {{ Write-Output $d.FileName }}",
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .map_err(|e| DialogError::Failed(format!("powershell spawn: {e}")))?;
    if !output.status.success() {
        return Err(DialogError::Failed(format!(
            "powershell exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(if path.is_empty() {
        None
    } else {
        Some(PathBuf::from(path))
    })
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn platform_pick(_suggested: &str) -> Result<Option<PathBuf>, DialogError> {
    // Mobile platforms expose file save through Storage Access Framework /
    // UIDocumentPickerViewController, both of which need an Activity/UIView
    // callback and aren't reachable from a synchronous shell-out. Callers fall
    // back to a default location (e.g. Downloads) when this returns.
    Err(DialogError::Unsupported)
}
