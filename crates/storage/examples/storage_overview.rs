//! Read-only storage overview. Walks personal folders; may take some time.
use rustclean_core::Progress;
use rustclean_safety::home_dir;
use rustclean_storage::overview::{self, Kind};

fn main() {
    let Some(home) = home_dir() else {
        eprintln!("HOME unavailable");
        return;
    };
    let report = overview::analyze(&home, &Progress::new());
    for kind in Kind::ALL {
        if matches!(kind, Kind::Docker | Kind::Other) {
            continue;
        }
        if report
            .buckets
            .get(&kind)
            .is_some_and(|bucket| bucket.unknown)
        {
            println!("{}: unknown", kind.title());
        } else {
            println!("{}: {} bytes", kind.title(), report.bytes(kind));
        }
    }
    println!("Docker: not queried by this example");
    println!("System & other: calculated by the app from total disk use");
    println!("unreadable: {}", report.unreadable);
}
