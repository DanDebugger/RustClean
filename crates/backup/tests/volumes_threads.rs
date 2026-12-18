//! A disk list that never returns must not cost a new stuck thread on every
//! refresh. The page refreshes on "Refresh drives" and after every change of
//! the picked folders.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustclean_backup::volumes::detect_with;

#[test]
fn repeated_refreshes_on_a_hung_mount_do_not_pile_up_stuck_readers() {
    let release = Arc::new(AtomicBool::new(false));
    let stuck = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    for _ in 0..6 {
        let (release, stuck) = (release.clone(), stuck.clone());
        let d = detect_with(
            Path::new("/Users/a"),
            &[],
            Duration::from_millis(30),
            move || {
                stuck.fetch_add(1, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                stuck.fetch_sub(1, Ordering::SeqCst);
                Vec::new()
            },
        );
        assert!(d.problem.is_some());
    }
    // Every call returned within its limit.
    assert!(started.elapsed() < Duration::from_secs(3));
    std::thread::sleep(Duration::from_millis(50));
    let piled = stuck.load(Ordering::SeqCst);
    release.store(true, Ordering::SeqCst);
    assert!(
        piled <= 1,
        "{piled} reader threads are stuck at once after 6 refreshes"
    );
}
