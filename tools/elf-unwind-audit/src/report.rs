// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Audit records exchanged between worker processes and the supervisor as tab-separated
//! lines, and their aggregation into a summary.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// One finding or statistic about one file.
#[derive(Clone, Debug)]
pub enum Rec {
    /// Inventory: machine, ELF class, byte order, type, build-id, feature list.
    File {
        machine: String,
        class: u8,
        endian: char,
        etype: String,
        build_id: String,
        features: String,
    },
    /// Structural or CFI anomaly.
    Anom {
        class: String,
        addr: u64,
        detail: String,
        bytes: String,
    },
    /// Differential disagreement with an oracle.
    Diff {
        oracle: String,
        class: String,
        section: String,
        fde_off: u64,
        loc: u64,
        detail: String,
    },
    /// Counter to be summed per machine.
    Count { key: String, value: u64 },
    /// Tool-level error for the file (worker crash, oracle failure, ...).
    Error { msg: String },
}

/// Longest field kept in a record, before escaping. Files control the text of many fields,
/// and the supervisor stops a worker that prints a line over 1 MiB.
const MAX_FIELD: usize = 8 << 10;

/// Escape a field, cutting it to [`MAX_FIELD`] bytes.
fn esc(s: &str) -> String {
    if s.len() <= MAX_FIELD {
        return esc_all(s);
    }
    // A character is at most four bytes long.
    let kept = (0..=MAX_FIELD).rev().find_map(|end| s.get(..end));
    format!("{}...", esc_all(kept.unwrap_or("")))
}

fn esc_all(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\0', "\\0")
}

fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('0') => out.push('\0'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl Rec {
    /// Serialize as one line (without the newline) for file `path`.
    pub fn to_line(&self, path: &str) -> String {
        let p = esc_all(path);
        match self {
            Rec::File {
                machine,
                class,
                endian,
                etype,
                build_id,
                features,
            } => format!(
                "F\t{p}\t{}\t{}\t{}\t{}\t{}\t{}",
                esc(machine),
                esc(&class.to_string()),
                esc(&endian.to_string()),
                esc(etype),
                esc(build_id),
                esc(features)
            ),
            Rec::Anom {
                class,
                addr,
                detail,
                bytes,
            } => format!(
                "A\t{p}\t{}\t{addr:#x}\t{}\t{}",
                esc(class),
                esc(detail),
                esc(bytes)
            ),
            Rec::Diff {
                oracle,
                class,
                section,
                fde_off,
                loc,
                detail,
            } => format!(
                "D\t{p}\t{}\t{}\t{}\t{fde_off:#x}\t{loc:#x}\t{}",
                esc(oracle),
                esc(class),
                esc(section),
                esc(detail)
            ),
            Rec::Count { key, value } => format!("C\t{p}\t{}\t{value}", esc(key)),
            Rec::Error { msg } => format!("E\t{p}\t{}", esc(msg)),
        }
    }

    /// Parse a line written by [`Rec::to_line`], returning the path and the record.
    pub fn from_line(line: &str) -> Option<(String, Rec)> {
        let f: Vec<&str> = line.split('\t').collect();
        let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
        let path = unesc(f.get(1)?);
        let rec = match *f.first()? {
            "F" => Rec::File {
                machine: unesc(f.get(2)?),
                class: unesc(f.get(3)?).parse().ok()?,
                endian: unesc(f.get(4)?).chars().next()?,
                etype: unesc(f.get(5)?),
                build_id: unesc(f.get(6)?),
                features: unesc(f.get(7)?),
            },
            "A" => Rec::Anom {
                class: unesc(f.get(2)?),
                addr: hex(f.get(3)?)?,
                detail: unesc(f.get(4)?),
                bytes: unesc(f.get(5)?),
            },
            "D" => Rec::Diff {
                oracle: unesc(f.get(2)?),
                class: unesc(f.get(3)?),
                section: unesc(f.get(4)?),
                fde_off: hex(f.get(5)?)?,
                loc: hex(f.get(6)?)?,
                detail: unesc(f.get(7)?),
            },
            "C" => Rec::Count {
                key: unesc(f.get(2)?),
                value: f.get(3)?.parse().ok()?,
            },
            "E" => Rec::Error {
                msg: unesc(f.get(2)?),
            },
            _ => return None,
        };
        Some((path, rec))
    }
}

/// Hex dump of up to `max` bytes.
pub fn hex_bytes(b: &[u8], max: usize) -> String {
    let mut s = String::new();
    for (i, x) in b.iter().take(max).enumerate() {
        if i > 0 {
            s.push(' ');
        }
        let _ = write!(s, "{x:02x}");
    }
    if b.len() > max {
        s.push_str(" ..");
    }
    s
}

/// `b` as hexadecimal digits.
pub fn hex_digits(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[derive(Default)]
struct ClassAgg {
    count: u64,
    files: BTreeSet<String>,
    examples: Vec<String>,
}

/// Aggregated view of all records of one scan.
#[derive(Default)]
pub struct Summary {
    machines: BTreeMap<String, BTreeMap<String, u64>>,
    anoms: BTreeMap<(String, String), ClassAgg>,
    diffs: BTreeMap<(String, String, String), ClassAgg>,
    /// The first errors, and how many there were.
    errors: Vec<String>,
    error_count: u64,
    file_machine: BTreeMap<String, String>,
}

const EXAMPLES: usize = 4;
/// Errors listed in the summary.
const MAX_ERRORS: usize = 200;

impl Summary {
    pub fn add(&mut self, path: &str, rec: &Rec) {
        match rec {
            Rec::File {
                machine, features, ..
            } => {
                self.file_machine.insert(path.to_string(), machine.clone());
                let m = self.machines.entry(machine.clone()).or_default();
                let files = m.entry("files".into()).or_default();
                *files = files.saturating_add(1);
                for f in features.split(',').filter(|f| !f.is_empty()) {
                    let slot = m.entry(format!("feature:{f}")).or_default();
                    *slot = slot.saturating_add(1);
                }
            }
            Rec::Count { key, value } => {
                let machine = self.machine_of(path);
                if let Some(class) = key.strip_prefix("anom:") {
                    let a = self
                        .anoms
                        .entry((machine.clone(), class.to_string()))
                        .or_default();
                    a.count = a.count.saturating_add(*value);
                    a.files.insert(path.to_string());
                } else if let Some((oracle, class)) =
                    key.strip_prefix("diff:").and_then(|k| k.split_once(':'))
                {
                    let a = self
                        .diffs
                        .entry((machine.clone(), oracle.to_string(), class.to_string()))
                        .or_default();
                    a.count = a.count.saturating_add(*value);
                    a.files.insert(path.to_string());
                }
                let slot = self
                    .machines
                    .entry(machine)
                    .or_default()
                    .entry(key.clone())
                    .or_default();
                *slot = slot.saturating_add(*value);
            }
            Rec::Anom {
                class,
                addr,
                detail,
                bytes,
            } => {
                let machine = self.machine_of(path);
                let a = self.anoms.entry((machine, class.clone())).or_default();
                // One example per path: the character after the path must be the
                // separator, so `/usr/bin/foo` does not suppress `/usr/bin/foobar`.
                let seen_path = a
                    .examples
                    .iter()
                    .any(|e| e.strip_prefix(path).is_some_and(|r| r.starts_with(' ')));
                if a.examples.len() < EXAMPLES && !seen_path {
                    a.examples
                        .push(format!("{path} @ {addr:#x}: {detail} [{bytes}]"));
                }
            }
            Rec::Diff {
                oracle,
                class,
                section,
                fde_off,
                loc,
                detail,
            } => {
                let machine = self.machine_of(path);
                let a = self
                    .diffs
                    .entry((machine, oracle.clone(), class.clone()))
                    .or_default();
                let seen_path = a
                    .examples
                    .iter()
                    .any(|e| e.strip_prefix(path).is_some_and(|r| r.starts_with(' ')));
                if a.examples.len() < EXAMPLES && !seen_path {
                    a.examples.push(format!(
                        "{path} {section} fde@{fde_off:#x} loc {loc:#x}: {detail}"
                    ));
                }
            }
            Rec::Error { msg } => {
                self.error_count = self.error_count.saturating_add(1);
                if self.errors.len() < MAX_ERRORS {
                    self.errors.push(format!("{path}: {msg}"));
                }
            }
        }
    }

    fn machine_of(&self, path: &str) -> String {
        self.file_machine
            .get(path)
            .cloned()
            .unwrap_or_else(|| "?".into())
    }

    /// Render the summary as plain text.
    pub fn render(&self, label: &str) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "# elf-unwind-audit summary: {label}\n");
        for (machine, m) in &self.machines {
            let g = |k: &str| m.get(k).copied().unwrap_or(0);
            let _ = writeln!(
                s,
                "## {machine}: files {} | .eh_frame FDEs {} | .debug_frame FDEs {} | CIEs {} | rows {} | exidx entries {}",
                g("files"),
                g("n:fde:eh"),
                g("n:fde:debug"),
                g("n:cie"),
                g("n:rows"),
                g("n:exidx")
            );
            for (k, v) in m {
                let _ = writeln!(s, "  {k} = {v}");
            }
            s.push('\n');
        }
        let _ = writeln!(s, "# Anomalies (machine, class): count, files\n");
        for ((machine, class), a) in &self.anoms {
            let _ = writeln!(
                s,
                "[{machine}] {class}: {} in {} files",
                a.count,
                a.files.len()
            );
            for e in &a.examples {
                let _ = writeln!(s, "    {e}");
            }
        }
        let _ = writeln!(
            s,
            "\n# Differential disagreements (machine, oracle, class)\n"
        );
        for ((machine, oracle, class), a) in &self.diffs {
            let _ = writeln!(
                s,
                "[{machine}] {oracle} {class}: {} in {} files",
                a.count,
                a.files.len()
            );
            for e in &a.examples {
                let _ = writeln!(s, "    {e}");
            }
        }
        let _ = writeln!(s, "\n# Errors ({})\n", self.error_count);
        for e in &self.errors {
            let _ = writeln!(s, "  {e}");
        }
        let more = self.error_count.saturating_sub(self.errors.len() as u64);
        if more > 0 {
            let _ = writeln!(s, "  ... and {more} more in records.tsv");
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_round_trip() {
        let r = Rec::Anom {
            class: "fde-overlap".into(),
            addr: 0x1234,
            detail: "a\tb\nc\\d".into(),
            bytes: "00 01".into(),
        };
        let line = r.to_line("/x/y z");
        let (p, back) = Rec::from_line(&line).unwrap();
        assert_eq!(p, "/x/y z");
        match back {
            Rec::Anom { detail, addr, .. } => {
                assert_eq!(detail, "a\tb\nc\\d");
                assert_eq!(addr, 0x1234);
            }
            _ => panic!("wrong kind"),
        }
    }

    #[test]
    fn all_kinds_round_trip_control_characters() {
        let recs = [
            Rec::File {
                machine: "x86\t64".into(),
                class: 2,
                endian: 'L',
                etype: "ET\rDYN".into(),
                build_id: "ab\0cd".into(),
                features: "eh_frame,debug_frame".into(),
            },
            Rec::Anom {
                class: "bad\tclass".into(),
                addr: 0x99,
                detail: "d\re\0f".into(),
                bytes: "00\t11".into(),
            },
            Rec::Diff {
                oracle: "read\relf".into(),
                class: "cfa-mismatch".into(),
                section: ".eh\tframe".into(),
                fde_off: 0x20,
                loc: 0x1000,
                detail: "x\ty\0z".into(),
            },
            Rec::Count {
                key: "n:rows".into(),
                value: 7,
            },
            Rec::Error {
                msg: "oops\tbad\r".into(),
            },
        ];
        for r in &recs {
            let line = r.to_line("/p/a\tb");
            let (p, back) = Rec::from_line(&line).unwrap();
            assert_eq!(p, "/p/a\tb");
            match (&back, r) {
                (Rec::File { machine: a, .. }, Rec::File { machine: b, .. }) => assert_eq!(a, b),
                (Rec::Anom { detail: a, .. }, Rec::Anom { detail: b, .. }) => assert_eq!(a, b),
                (Rec::Diff { oracle: a, .. }, Rec::Diff { oracle: b, .. }) => assert_eq!(a, b),
                (Rec::Count { key: a, value: x }, Rec::Count { key: b, value: y }) => {
                    assert_eq!(a, b);
                    assert_eq!(x, y);
                }
                (Rec::Error { msg: a }, Rec::Error { msg: b }) => assert_eq!(a, b),
                _ => panic!("wrong kind: {back:?} vs {r:?}"),
            }
        }
    }

    #[test]
    fn summary_counts_errors_that_it_does_not_list() {
        let mut s = Summary::default();
        for i in 0..MAX_ERRORS + 5 {
            let msg = format!("error {i}");
            s.add("/a", &Rec::Error { msg });
        }
        let text = s.render("x");
        assert!(text.contains("# Errors (205)"));
        assert!(text.contains("... and 5 more"));
    }

    #[test]
    fn summary_example_dedup_is_path_exact() {
        let mut s = Summary::default();
        let anom = |detail: &str| Rec::Anom {
            class: "c".into(),
            addr: 0x10,
            detail: detail.into(),
            bytes: String::new(),
        };
        s.add("/usr/bin/foo", &anom("first"));
        s.add("/usr/bin/foobar", &anom("second"));
        s.add("/usr/bin/foo", &anom("again"));
        let agg = &s.anoms[&("?".to_string(), "c".to_string())];
        assert_eq!(agg.examples.len(), 2, "examples: {:?}", agg.examples);
    }
}
