//! Read-only visibility check. Prints counts only, without local paths.

fn main() {
    let Some(home) = rustclean_safety::home_dir() else {
        eprintln!("Home directory is unavailable.");
        return;
    };
    let report = rustclean_security::scan_processes(&home);
    let review = report.processes.iter().filter(|p| p.needs_review()).count();
    println!("Running processes: {}", report.processes.len());
    println!("Review signals: {review}");
    println!("Paths unavailable: {}", report.unavailable_paths);
}
