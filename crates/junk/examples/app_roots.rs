//! Read-only: prints the cache roots App Caches would offer for one app.
//!
//! `cargo run -p rustclean-junk --example app_roots -- "Slack" com.tinyspeck.slackmacgap`

use rustclean_core::CleanupModule;
use rustclean_junk::{AppCachesModule, AppKey};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(name) = args.next() else {
        eprintln!("usage: app_roots <app name> [bundle id]");
        std::process::exit(2);
    };
    let bundle_id = args.next();
    let Some(home) = rustclean_safety::home_dir() else {
        eprintln!("no home folder");
        std::process::exit(1);
    };
    let mut module = AppCachesModule::new(home.clone());
    module.refresh();
    let found = module.roots_for(&AppKey { name, bundle_id });
    for (label, roots) in [("exact", &found.exact), ("by name", &found.by_name)] {
        println!("{label}: {}", roots.len());
        for r in roots {
            println!("  {}", r.display());
        }
    }
}
