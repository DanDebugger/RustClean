//! Read-only five-second sampler probe. No apps are quit.
use std::time::Duration;

use rustclean_monitor::{Cadence, Monitor};

fn main() {
    let monitor = Monitor::start(|| {});
    monitor.set_cadence(Cadence::Fast);
    std::thread::sleep(Duration::from_secs(5));
    if let Some(s) = monitor.latest() {
        println!(
            "pressure={:?} total={} in_use={} cached={} compressed={} swap={} samples={}",
            s.pressure,
            s.total,
            s.used_by_apps,
            s.cached,
            s.compressed,
            s.swap_used,
            monitor.history().len()
        );
        println!(
            "top apps: {:?}",
            monitor
                .top_apps(5)
                .iter()
                .map(|a| (&a.name, a.bytes))
                .collect::<Vec<_>>()
        );
    } else {
        eprintln!("no memory sample available");
    }
}
