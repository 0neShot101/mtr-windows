// SPDX-License-Identifier: GPL-2.0-only

//! Statistics that say how much a measurement proves.

use crate::trace::Sample;

/// Normal quantile of a 95 % interval.
const Z: f64 = 1.96;
/// Probes from which a clear result counts as well supported.
const MANY_PROBES: usize = 30;
/// Shortest run of lost probes that can be a burst.
const BURST_LENGTH: usize = 3;
/// Shortest run of lost probes at the end of the trace that can be an outage.
const OUTAGE_LENGTH: usize = 5;
/// A run is a burst if independent losses would produce it less often than this.
const CHANCE_LIMIT: f64 = 0.05;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    /// Combines the sample size with whether the result clears its threshold by a safe margin.
    pub fn from_evidence(probes: usize, is_clear: bool) -> Self {
        match (probes >= MANY_PROBES, is_clear) {
            (true, true) => Confidence::High,
            (false, false) => Confidence::Low,
            _ => Confidence::Medium,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// Range in percent that holds the true loss rate with 95 % certainty (Wilson score interval).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LossRange {
    pub low: f64,
    pub high: f64,
}

impl LossRange {
    pub fn new(lost: i32, probes: i32) -> Self {
        if probes <= 0 {
            return Self {
                low: 0.0,
                high: 100.0,
            };
        }

        let count = f64::from(probes);
        let rate = f64::from(lost) / count;
        let square = Z * Z;
        let scale = 1.0 + square / count;
        let center = (rate + square / (2.0 * count)) / scale;
        let spread =
            Z * (rate * (1.0 - rate) / count + square / (4.0 * count * count)).sqrt() / scale;

        Self {
            low: (center - spread).max(0.0) * 100.0,
            high: (center + spread).min(1.0) * 100.0,
        }
    }
}

/// A run of consecutive lost probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Streak {
    pub length: usize,
    /// History column of the first lost probe.
    pub start: u64,
}

/// How losses are spread over the history of a hop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LossPattern {
    pub probes: usize,
    pub lost: usize,
    pub longest: Streak,
    /// Losses since the last answer.
    pub trailing: Streak,
}

impl LossPattern {
    pub fn new(samples: &[Sample]) -> Self {
        let mut pattern = Self {
            probes: samples.len(),
            ..Self::default()
        };
        let mut current = Streak::default();

        for sample in samples {
            if !sample.is_lost() {
                current = Streak::default();
                continue;
            }

            if current.length == 0 {
                current.start = sample.column;
            }

            current.length += 1;
            pattern.lost += 1;

            if current.length > pattern.longest.length {
                pattern.longest = current;
            }
        }

        pattern.trailing = current;
        pattern
    }

    /// The longest run, if chance alone would hardly produce it.
    pub fn burst(&self) -> Option<Streak> {
        self.unlikely(self.longest, BURST_LENGTH)
    }

    /// The run at the end of the history, if answers have really stopped.
    pub fn outage(&self) -> Option<Streak> {
        let is_first_loss = self.trailing.length == self.lost;

        // After a clean start, chance would have spread the losses over the whole trace.
        if is_first_loss && self.trailing.length >= OUTAGE_LENGTH {
            return Some(self.trailing);
        }

        self.unlikely(self.trailing, OUTAGE_LENGTH)
    }

    /// Whether every loss stands alone.
    pub fn is_scattered(&self) -> bool {
        self.longest.length == 1
    }

    fn unlikely(&self, streak: Streak, shortest: usize) -> Option<Streak> {
        if streak.length < shortest {
            return None;
        }

        let rate = self.lost as f64 / self.probes as f64;
        // Expected number of runs this long if every probe were lost independently.
        let expected = self.probes as f64 * rate.powi(streak.length as i32) * (1.0 - rate);

        (expected < CHANCE_LIMIT).then_some(streak)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::PING_UNANSWERED;

    fn pattern(history: &str) -> LossPattern {
        let samples: Vec<Sample> = history
            .chars()
            .enumerate()
            .map(|(column, character)| Sample {
                column: column as u64,
                ping: if character == '?' { PING_UNANSWERED } else { 1 },
                address: None,
            })
            .collect();

        LossPattern::new(&samples)
    }

    #[test]
    fn loss_range_narrows_with_more_probes() {
        let few = LossRange::new(1, 10);
        let many = LossRange::new(100, 1000);

        assert!((few.low - 1.8).abs() < 0.1 && (few.high - 40.4).abs() < 0.1);
        assert!((many.low - 8.3).abs() < 0.1 && (many.high - 12.0).abs() < 0.1);
        assert_eq!(LossRange::new(0, 50).low, 0.0);
        assert_eq!(LossRange::new(0, 0).high, 100.0);
    }

    #[test]
    fn a_long_run_is_a_burst_and_scattered_losses_are_not() {
        let burst = pattern(&format!("{}????{}", ".".repeat(30), ".".repeat(30)));
        let scattered = pattern(&".....?....".repeat(8));

        assert_eq!(
            burst.burst(),
            Some(Streak {
                length: 4,
                start: 30
            })
        );
        assert_eq!(burst.outage(), None);
        assert_eq!(scattered.burst(), None);
    }

    #[test]
    fn runs_expected_from_heavy_loss_are_not_bursts() {
        assert_eq!(pattern(&"???.?..".repeat(10)).burst(), None);
    }

    #[test]
    fn an_outage_reaches_the_newest_probe() {
        let stopped = pattern(&format!("{}??????", ".".repeat(20)));

        assert_eq!(
            stopped.outage(),
            Some(Streak {
                length: 6,
                start: 20
            })
        );
        assert_eq!(pattern("....................????").outage(), None);
        assert_eq!(
            pattern(".....?????").outage().map(|streak| streak.length),
            Some(5)
        );
        assert_eq!(pattern("?.?.?.?????").outage(), None);
    }
}
