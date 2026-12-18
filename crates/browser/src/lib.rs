//! Chromium-family browsers. Google Chrome is verified on a real machine;
//! Edge, Brave, Vivaldi, Chromium and Arc (macOS) are in the same
//! [`spec::SPECS`] table but unverified, so they only ever offer `Review`
//! files. Safari and Firefox are planned.

pub mod chrome;
pub mod engine;
pub mod module;
pub mod spec;

pub use chrome::{ChromeClassifier, ChromeInstallation, ChromeProfile, is_chrome_running};
pub use engine::{BrowserClassifier, BrowserInstallation, BrowserProfile, is_running};
pub use module::{BrowserModule, detected_modules};
pub use spec::{BrowserSpec, SPECS};
