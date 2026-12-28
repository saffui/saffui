use std::time::{Duration, Instant};

/// Runs both in turn, in batches of some milliseconds, for three seconds, and
/// prints the median of each and the cost of the second beside the first.
pub fn compare(what: &str, mut first: impl FnMut(), mut second: impl FnMut()) {
    let started = Instant::now();
    first();
    second();
    let once = started.elapsed() / 2;
    let batch = (Duration::from_millis(4).as_nanos() / once.as_nanos().max(1)).clamp(1, 1000);
    let time = |run: &mut dyn FnMut()| {
        let started = Instant::now();
        (0..batch).for_each(|_| run());
        started.elapsed().as_secs_f64() * 1e6 / f64::from(u32::try_from(batch).expect("a count"))
    };
    let (mut of_first, mut of_second) = (Vec::new(), Vec::new());
    while started.elapsed() < Duration::from_secs(3) {
        of_first.push(time(&mut first));
        of_second.push(time(&mut second));
    }
    let find_median = |times: &mut Vec<f64>| {
        times.sort_by(f64::total_cmp);
        times[times.len() / 2]
    };
    let (first, second) = (find_median(&mut of_first), find_median(&mut of_second));
    let more = (second / first - 1.0) * 100.0;
    println!("{what:<28}{first:>10.1} us {second:>10.1} us {more:>+7.1} %");
}
