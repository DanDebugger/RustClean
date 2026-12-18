//! Running detection: the exact main process name per browser, never the
//! helpers. Uses a copy of `sleep` renamed to the process name under test.
#![cfg(target_os = "macos")]

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use rustclean_browser::{BrowserModule, SPECS, is_running};
use rustclean_core::CleanupModule;

struct Fake(Child, #[allow(dead_code)] tempfile::TempDir);
impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts a process whose name is `name`. `None` if the environment does not
/// allow running a re-signed copy of `sleep`.
fn spawn_named(name: &str) -> Option<Fake> {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join(name);
    fs::copy("/bin/sleep", &exe).ok()?;
    let signed = Command::new("codesign")
        .args(["--force", "-s", "-"])
        .arg(&exe)
        .stderr(Stdio::null())
        .status()
        .ok()?
        .success();
    if !signed {
        return None;
    }
    let child = Command::new(&exe)
        .arg("30")
        .stdout(Stdio::null())
        .spawn()
        .ok()?;
    std::thread::sleep(std::time::Duration::from_millis(300));
    Some(Fake(child, dir))
}

fn spec(id: &str) -> &'static rustclean_browser::BrowserSpec {
    SPECS.iter().copied().find(|s| s.id == id).unwrap()
}

#[test]
fn main_process_is_detected_and_helpers_are_not() {
    for (id, main, helper) in [
        ("edge", "Microsoft Edge", "Microsoft Edge Helper"),
        ("brave", "Brave Browser", "Brave Browser Helper"),
        ("arc", "Arc", "Arc Helper"),
    ] {
        let s = spec(id);
        assert_eq!(s.process_name, Some(main), "{id}");
        let was_running = is_running(s);
        if !was_running {
            let Some(h) = spawn_named(helper) else {
                eprintln!("cannot spawn a fake process here; skipping {id}");
                continue;
            };
            assert!(!is_running(s), "{id}: helper must not count as the browser");
            drop(h);
            let m = BrowserModule::new(s, Path::new("/nonexistent").to_path_buf());
            assert!(m.active_warning().is_none(), "{id}");
        }
        if !was_running {
            let Some(_p) = spawn_named(main) else {
                continue;
            };
            assert!(is_running(s), "{id}: main process not detected");
            let m = BrowserModule::new(s, Path::new("/nonexistent").to_path_buf());
            let w = m.active_warning().expect("warning for running browser");
            assert!(w.starts_with(&format!("{} is running.", s.name)), "{w}");
            assert!(
                w.contains(&format!("Quit {} for best results.", s.short)),
                "{w}"
            );
            // The warning names only this browser.
            for other in SPECS.iter().filter(|o| o.id != id && o.short != s.short) {
                assert!(!w.contains(other.name), "{w}");
            }
        }
    }
}

#[test]
fn chrome_warning_text_is_unchanged() {
    let s = spec("chrome");
    if is_running(s) {
        return;
    }
    let Some(_p) = spawn_named("Google Chrome") else {
        return;
    };
    let m = BrowserModule::new(s, Path::new("/nonexistent").to_path_buf());
    assert_eq!(
        m.active_warning().unwrap(),
        "Google Chrome is running. Removing cache files while Chrome is open may make it \
         rebuild them or lose cached data it is using. Quit Chrome for best results."
    );
}
