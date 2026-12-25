//! Volumetric attacks: floods that fill the VM's network link before any
//! filter here can help (Azure's free protection does not stop them all).
//! The gateway reads its interface's counters every second and reports
//! the incoming bandwidth, packet rate and drops, and the share of the
//! link in use. When that share stays over `threshold` for `for_secs`, it
//! writes a `volumetric_suspected` audit event (at most every ten
//! minutes) and, with `under_attack = true`, turns the under-attack mode
//! on. What to do next is in docs/ddos-runbook.md.

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumetricConfig {
    /// The public interface.
    #[serde(default = "default_interface")]
    pub interface: String,
    /// The VM's network bandwidth (its size's limit), in Mbit/s.
    pub capacity_mbps: u64,
    /// Share of the link that counts as an attack.
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_for")]
    pub for_secs: u64,
    /// Turn the under-attack mode on as well.
    #[serde(default = "default_true")]
    pub under_attack: bool,
    /// Where interface counters are (tests point it elsewhere).
    #[serde(default = "default_dir")]
    pub statistics_dir: PathBuf,
}

fn default_interface() -> String {
    "eth0".into()
}
fn default_threshold() -> f64 {
    0.8
}
fn default_for() -> u64 {
    3
}
fn default_true() -> bool {
    true
}
fn default_dir() -> PathBuf {
    "/sys/class/net".into()
}

impl VolumetricConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.capacity_mbps >= 1,
            "volumetric.capacity_mbps must be at least 1"
        );
        anyhow::ensure!(
            self.threshold > 0.0 && self.threshold <= 1.0,
            "volumetric.threshold must be in (0, 1]"
        );
        anyhow::ensure!(self.for_secs >= 1, "volumetric.for_secs must be at least 1");
        Ok(())
    }
}

/// An interface's receive counters at a moment.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sample {
    /// Seconds (any origin).
    pub at: f64,
    pub bytes: u64,
    pub packets: u64,
    pub dropped: u64,
}

pub fn read(dir: &Path, interface: &str, at: f64) -> std::io::Result<Sample> {
    let stat = |name: &str| -> std::io::Result<u64> {
        let text = std::fs::read_to_string(dir.join(interface).join("statistics").join(name))?;
        text.trim()
            .parse()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, name.to_string()))
    };
    Ok(Sample {
        at,
        bytes: stat("rx_bytes")?,
        packets: stat("rx_packets")?,
        dropped: stat("rx_dropped").unwrap_or(0),
    })
}

/// Rates between two samples.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rates {
    pub bits_per_second: f64,
    pub packets_per_second: f64,
    pub dropped_per_second: f64,
}

pub fn rates(before: &Sample, after: &Sample) -> Rates {
    let dt = (after.at - before.at).max(0.001);
    // Counters reset (an interface coming back): no rate.
    let delta = |a: u64, b: u64| b.saturating_sub(a) as f64;
    Rates {
        bits_per_second: delta(before.bytes, after.bytes) * 8.0 / dt,
        packets_per_second: delta(before.packets, after.packets) / dt,
        dropped_per_second: delta(before.dropped, after.dropped) / dt,
    }
}

/// The alert's memory between seconds.
#[derive(Default, Debug)]
pub struct Watch {
    over: u64,
    last_alert: Option<u64>,
}

impl Watch {
    /// One second's share of the link in use; true when it is time to
    /// alert (sustained, and not alerted in the last ten minutes).
    pub fn observe(&mut self, config: &VolumetricConfig, utilization: f64, now: u64) -> bool {
        if utilization < config.threshold {
            self.over = 0;
            return false;
        }
        self.over += 1;
        if self.over < config.for_secs || self.last_alert.is_some_and(|t| now < t + 600) {
            return false;
        }
        self.last_alert = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(dir: &Path) -> VolumetricConfig {
        VolumetricConfig {
            interface: "eth9".into(),
            capacity_mbps: 1000,
            threshold: 0.8,
            for_secs: 3,
            under_attack: true,
            statistics_dir: dir.to_path_buf(),
        }
    }

    fn write(dir: &Path, bytes: u64, packets: u64, dropped: u64) {
        let stats = dir.join("eth9/statistics");
        std::fs::create_dir_all(&stats).unwrap();
        std::fs::write(stats.join("rx_bytes"), format!("{bytes}\n")).unwrap();
        std::fs::write(stats.join("rx_packets"), format!("{packets}\n")).unwrap();
        std::fs::write(stats.join("rx_dropped"), format!("{dropped}\n")).unwrap();
    }

    #[test]
    fn rates_from_interface_counters() {
        let dir = std::env::temp_dir().join(format!("wafi-nic-{}", wafi_common::rand::u64(..)));
        write(&dir, 1_000, 10, 0);
        let a = read(&dir, "eth9", 0.0).unwrap();
        // 125 MB and 100,000 packets in a second: 1 Gbit/s.
        write(&dir, 125_001_000, 100_010, 50);
        let b = read(&dir, "eth9", 1.0).unwrap();
        let r = rates(&a, &b);
        assert_eq!(r.bits_per_second, 1_000_000_000.0);
        assert_eq!(r.packets_per_second, 100_000.0);
        assert_eq!(r.dropped_per_second, 50.0);
        // A counter reset is not a negative rate.
        write(&dir, 5, 1, 0);
        let c = read(&dir, "eth9", 2.0).unwrap();
        assert_eq!(rates(&b, &c).bits_per_second, 0.0);
        assert!(read(&dir, "nope", 0.0).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sustained_floods_alert_once_in_ten_minutes() {
        let c = config(Path::new("/tmp"));
        let mut w = Watch::default();
        assert!(!w.observe(&c, 0.9, 100));
        assert!(!w.observe(&c, 0.9, 101));
        assert!(w.observe(&c, 0.95, 102), "three seconds over 80%");
        assert!(!w.observe(&c, 0.95, 103), "not again so soon");
        assert!(!w.observe(&c, 0.2, 104));
        for s in 105..800 {
            w.observe(&c, 0.95, s);
        }
        // Ten minutes after the first alert, it may alert again.
        let mut w2 = Watch::default();
        for s in 0..3 {
            w2.observe(&c, 0.9, s);
        }
        assert!(!w2.observe(&c, 0.9, 300));
        assert!(w2.observe(&c, 0.9, 603));
        assert!(c.validate().is_ok());
        assert!(
            VolumetricConfig {
                threshold: 0.0,
                ..c
            }
            .validate()
            .is_err()
        );
    }
}
