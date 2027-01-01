// ©AngelaMos | 2026
// model.rs
//
// Domain types for the intelligence store
//
// These describe what the store holds (a fingerprint, its kind, and how its
// label is classified) and what a lookup returns (a set of hits and the
// verdict they add up to). The scoring lives here too, kept apart from the SQL
// so it can be unit tested on plain values with no database in the picture.
//
// Key exports:
//   FpKind, Category - which method made a fingerprint, and what its label stands for
//   IntelHit, MatchStrength - a listed fingerprint that matched, and how closely
//   MatchReport - from_hits() scores the hits of a lookup into a Verdict
//   CatalogEntry - a listed fingerprint that a search found, without a score
//
// Connects to:
//   matcher.rs - makes the reports and the catalog entries
//   detect.rs - raises alerts from the verdicts
//   import.rs, seed.rs - give every fingerprint its Category
//   report.rs, serve.rs - show reports and catalog entries

use std::fmt;

use serde::Serialize;

const MALICIOUS_THRESHOLD: f64 = 0.8;

const BENIGN_THRESHOLD: f64 = 0.2;

const SUSPICIOUS_VOTE: f64 = 0.5;

const LOWEST_DISPUTED_SCORE: f64 = 0.25;
const HIGHEST_DISPUTED_SCORE: f64 = 0.75;

const CONFIDENCE_FLOOR: f64 = 0.6;

const CONFIDENCE_CORROBORATION: f64 = 0.4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FpKind {
    Ja3,
    Ja3s,
    Ja4,
    Ja4s,
    Ja4h,
    Ja4x,
    Ja4t,
    Ja4ts,
}

impl FpKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            FpKind::Ja3 => "ja3",
            FpKind::Ja3s => "ja3s",
            FpKind::Ja4 => "ja4",
            FpKind::Ja4s => "ja4s",
            FpKind::Ja4h => "ja4h",
            FpKind::Ja4x => "ja4x",
            FpKind::Ja4t => "ja4t",
            FpKind::Ja4ts => "ja4ts",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "ja3" => FpKind::Ja3,
            "ja3s" => FpKind::Ja3s,
            "ja4" => FpKind::Ja4,
            "ja4s" => FpKind::Ja4s,
            "ja4h" => FpKind::Ja4h,
            "ja4x" => FpKind::Ja4x,
            "ja4t" => FpKind::Ja4t,
            "ja4ts" => FpKind::Ja4ts,
            _ => return None,
        })
    }

    pub const fn supports_partial(self) -> bool {
        matches!(self, FpKind::Ja4)
    }
}

impl fmt::Display for FpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Malware,
    C2,
    Tool,
    Benign,
    Os,
    Unknown,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::Malware => "malware",
            Category::C2 => "c2",
            Category::Tool => "tool",
            Category::Benign => "benign",
            Category::Os => "os",
            Category::Unknown => "unknown",
        }
    }

    pub fn from_token(token: &str) -> Self {
        match token.trim().to_ascii_lowercase().as_str() {
            "malware" => Category::Malware,
            "c2" => Category::C2,
            "tool" => Category::Tool,
            "benign" => Category::Benign,
            "os" => Category::Os,
            _ => Category::Unknown,
        }
    }

    pub const fn severity(self) -> Severity {
        match self {
            Category::Malware | Category::C2 => Severity::Malicious,
            Category::Tool | Category::Unknown => Severity::Suspicious,
            Category::Benign | Category::Os => Severity::Benign,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Malicious,
    Suspicious,
    Benign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStrength {
    Exact,
    CipherAndPrefix,
    CipherOnly,
}

impl MatchStrength {
    pub const fn as_str(self) -> &'static str {
        match self {
            MatchStrength::Exact => "exact",
            MatchStrength::CipherAndPrefix => "cipher_and_prefix",
            MatchStrength::CipherOnly => "cipher_only",
        }
    }

    pub const fn weight(self) -> f64 {
        match self {
            MatchStrength::Exact => 1.0,
            MatchStrength::CipherAndPrefix => 0.8,
            MatchStrength::CipherOnly => 0.55,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IntelHit {
    pub kind: FpKind,
    pub value: String,
    pub label: String,
    pub category: Category,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub strength: MatchStrength,
}

impl fmt::Display for IntelHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}", self.label, self.source)?;
        if self.strength != MatchStrength::Exact {
            write!(f, ", {}", self.strength.as_str())?;
        }
        f.write_str(")")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CatalogEntry {
    pub kind: FpKind,
    pub value: String,
    pub label: String,
    pub category: Category,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Malicious,
    Suspicious,
    Benign,
    Unknown,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::Malicious => "malicious",
            Verdict::Suspicious => "suspicious",
            Verdict::Benign => "benign",
            Verdict::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchReport {
    pub kind: FpKind,
    pub observed: String,
    pub verdict: Verdict,
    pub threat_score: f64,
    pub confidence: f64,
    pub hits: Vec<IntelHit>,
}

impl MatchReport {
    pub fn has_hits(&self) -> bool {
        !self.hits.is_empty()
    }

    pub fn deciding_hits(&self) -> impl Iterator<Item = &IntelHit> {
        let strength = voting_strength(&self.hits);
        self.hits
            .iter()
            .filter(move |hit| Some(hit.strength) == strength)
    }

    pub fn from_hits(kind: FpKind, observed: String, hits: Vec<IntelHit>) -> Self {
        let Some(strength) = voting_strength(&hits) else {
            return Self {
                kind,
                observed,
                verdict: Verdict::Unknown,
                threat_score: 0.0,
                confidence: 0.0,
                hits,
            };
        };

        let votes = |severity| {
            count_to_f64(
                hits.iter()
                    .filter(|hit| hit.strength == strength && hit.category.severity() == severity)
                    .count(),
            )
        };
        let malicious = votes(Severity::Malicious);
        let suspicious = votes(Severity::Suspicious);
        let benign = votes(Severity::Benign);
        let total = malicious + suspicious + benign;
        let share_with =
            |doubts: f64| (malicious + SUSPICIOUS_VOTE * doubts) / (malicious + doubts + benign);
        let share = share_with(suspicious).max(share_with(0.0));
        let is_disputed = strength == MatchStrength::Exact && benign > 0.0 && benign < total;
        let threat_score = if is_disputed {
            share.clamp(LOWEST_DISPUTED_SCORE, HIGHEST_DISPUTED_SCORE)
        } else {
            share
        };

        let (verdict, agreeing) = if threat_score <= BENIGN_THRESHOLD {
            (Verdict::Benign, benign)
        } else if threat_score >= MALICIOUS_THRESHOLD && strength == MatchStrength::Exact {
            (Verdict::Malicious, malicious)
        } else {
            (Verdict::Suspicious, total)
        };

        let corroboration = 1.0 - 1.0 / (1.0 + agreeing);
        let confidence =
            strength.weight() * (CONFIDENCE_FLOOR + CONFIDENCE_CORROBORATION * corroboration);

        Self {
            kind,
            observed,
            verdict,
            threat_score,
            confidence,
            hits,
        }
    }
}

fn voting_strength(hits: &[IntelHit]) -> Option<MatchStrength> {
    [MatchStrength::Exact, MatchStrength::CipherAndPrefix]
        .into_iter()
        .find(|strength| hits.iter().any(|hit| hit.strength == *strength))
}

fn count_to_f64(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::{Category, FpKind, IntelHit, MatchReport, MatchStrength, Severity, Verdict};

    fn hit(category: Category, strength: MatchStrength) -> IntelHit {
        IntelHit {
            kind: FpKind::Ja3,
            value: "x".into(),
            label: "x".into(),
            category,
            source: "s".into(),
            reference: None,
            strength,
        }
    }

    #[test]
    fn kind_tokens_round_trip() {
        for kind in [
            FpKind::Ja3,
            FpKind::Ja3s,
            FpKind::Ja4,
            FpKind::Ja4s,
            FpKind::Ja4h,
            FpKind::Ja4x,
            FpKind::Ja4t,
            FpKind::Ja4ts,
        ] {
            assert_eq!(FpKind::from_token(kind.as_str()), Some(kind));
        }
        assert_eq!(FpKind::from_token("nope"), None);
    }

    #[test]
    fn only_ja4_supports_partial() {
        assert!(FpKind::Ja4.supports_partial());
        assert!(!FpKind::Ja3.supports_partial());
        assert!(!FpKind::Ja4s.supports_partial());
    }

    #[test]
    fn category_severity_mapping() {
        assert_eq!(Category::Malware.severity(), Severity::Malicious);
        assert_eq!(Category::C2.severity(), Severity::Malicious);
        assert_eq!(Category::Tool.severity(), Severity::Suspicious);
        assert_eq!(Category::Unknown.severity(), Severity::Suspicious);
        assert_eq!(Category::Benign.severity(), Severity::Benign);
        assert_eq!(Category::Os.severity(), Severity::Benign);
    }

    #[test]
    fn no_hits_is_unknown() {
        let report = MatchReport::from_hits(FpKind::Ja3, "x".into(), vec![]);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert!(report.threat_score.abs() < 1e-9);
        assert!(report.confidence.abs() < 1e-9);
        assert!(!report.has_hits());
    }

    #[test]
    fn single_exact_malware_is_malicious() {
        let report = MatchReport::from_hits(
            FpKind::Ja3,
            "x".into(),
            vec![hit(Category::Malware, MatchStrength::Exact)],
        );
        assert_eq!(report.verdict, Verdict::Malicious);
        assert!((report.threat_score - 1.0).abs() < 1e-9);
        assert!((report.confidence - 0.8).abs() < 1e-9);
    }

    #[test]
    fn single_benign_is_benign() {
        let report = MatchReport::from_hits(
            FpKind::Ja3,
            "x".into(),
            vec![hit(Category::Benign, MatchStrength::Exact)],
        );
        assert_eq!(report.verdict, Verdict::Benign);
        assert!((report.threat_score - 0.0).abs() < 1e-9);
        assert!((report.confidence - 0.8).abs() < 1e-9);
    }

    #[test]
    fn malicious_and_benign_collision_is_suspicious() {
        let report = MatchReport::from_hits(
            FpKind::Ja3,
            "x".into(),
            vec![
                hit(Category::Malware, MatchStrength::Exact),
                hit(Category::Benign, MatchStrength::Exact),
            ],
        );
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert!((report.threat_score - 0.5).abs() < 1e-9);
        let expected = 1.0 * (0.6 + 0.4 * (1.0 - 1.0 / 3.0));
        assert!((report.confidence - expected).abs() < 1e-9);
    }

    #[test]
    fn dual_use_tool_alone_is_suspicious() {
        let report = MatchReport::from_hits(
            FpKind::Ja3,
            "x".into(),
            vec![hit(Category::Tool, MatchStrength::Exact)],
        );
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert!((report.threat_score - 0.5).abs() < 1e-9);
    }

    fn score(hits: Vec<IntelHit>) -> MatchReport {
        MatchReport::from_hits(FpKind::Ja4, "x".into(), hits)
    }

    #[test]
    fn a_near_match_leans_like_the_exact_one_but_never_accuses() {
        for (category, exact, near) in [
            (Category::Malware, Verdict::Malicious, Verdict::Suspicious),
            (Category::Tool, Verdict::Suspicious, Verdict::Suspicious),
            (Category::Benign, Verdict::Benign, Verdict::Benign),
        ] {
            let exact_report = score(vec![hit(category, MatchStrength::Exact)]);
            let near_report = score(vec![hit(category, MatchStrength::CipherAndPrefix)]);
            assert_eq!(exact_report.verdict, exact, "{category:?}");
            assert_eq!(near_report.verdict, near, "{category:?}");
            assert!(near_report.confidence < exact_report.confidence);
        }
    }

    fn voted([malware, doubts, harmless]: [usize; 3], strength: MatchStrength) -> MatchReport {
        let hits = [
            vec![hit(Category::Malware, strength); malware],
            vec![hit(Category::Unknown, strength); doubts],
            vec![hit(Category::Benign, strength); harmless],
        ];
        score(hits.concat())
    }

    #[test]
    fn an_exact_match_that_malware_and_somebody_harmless_have_is_suspicious() {
        for (counts, threat_score) in [
            ([0, 1, 1], 0.25),
            ([0, 1, 9], 0.25),
            ([0, 9, 1], 0.45),
            ([1, 0, 1], 0.5),
            ([1, 0, 9], 0.25),
            ([4, 0, 1], 0.75),
            ([9, 9, 1], 0.75),
        ] {
            let report = voted(counts, MatchStrength::Exact);
            assert_eq!(report.verdict, Verdict::Suspicious, "{counts:?}");
            let difference = report.threat_score - threat_score;
            assert!(difference.abs() < 1e-9, "{counts:?}: {difference}");
        }
    }

    #[test]
    fn harmless_entries_can_outvote_an_accusation_in_a_near_match() {
        for (counts, verdict) in [
            ([0, 1, 1], Verdict::Suspicious),
            ([0, 1, 2], Verdict::Benign),
            ([1, 0, 3], Verdict::Suspicious),
            ([1, 0, 4], Verdict::Benign),
            ([1, 1, 4], Verdict::Suspicious),
        ] {
            let report = voted(counts, MatchStrength::CipherAndPrefix);
            assert_eq!(report.verdict, verdict, "{counts:?}");
        }
    }

    #[test]
    fn a_doubt_takes_nothing_from_a_plain_accusation() {
        let alone = voted([1, 0, 0], MatchStrength::Exact);
        for doubts in [1, 2, 9] {
            let doubted = voted([1, doubts, 0], MatchStrength::Exact);
            assert_eq!(doubted.verdict, Verdict::Malicious, "{doubts}");
            assert!((doubted.threat_score - alone.threat_score).abs() < 1e-9);
            assert!((doubted.confidence - alone.confidence).abs() < 1e-9);
        }
    }

    #[test]
    fn a_doubt_never_lowers_the_threat_score() {
        for strength in [MatchStrength::Exact, MatchStrength::CipherAndPrefix] {
            for [malware, harmless] in [[1, 0], [0, 1], [1, 1], [2, 1], [1, 4], [4, 1]] {
                let scores = [0, 1, 2, 9]
                    .map(|doubts| voted([malware, doubts, harmless], strength).threat_score);
                let is_no_lower = |score: &f64| *score >= scores[0];
                assert!(scores.iter().all(is_no_lower), "{strength:?}: {scores:?}");
            }
        }
    }

    #[test]
    fn a_shared_cipher_list_alone_decides_nothing() {
        for category in [Category::Malware, Category::Tool, Category::Benign] {
            let report = score(vec![hit(category, MatchStrength::CipherOnly); 3]);
            assert_eq!(report.verdict, Verdict::Unknown, "{category:?}");
            assert_eq!(report.hits.len(), 3, "the rows stay as context");
        }
    }

    #[test]
    fn weaker_hits_do_not_vote_beside_a_stronger_one() {
        for (strongest, verdict) in [
            (MatchStrength::Exact, Verdict::Malicious),
            (MatchStrength::CipherAndPrefix, Verdict::Suspicious),
        ] {
            let alone = score(vec![hit(Category::Malware, strongest)]);
            let mut hits = vec![hit(Category::Malware, strongest)];
            for weaker in [MatchStrength::CipherAndPrefix, MatchStrength::CipherOnly] {
                if weaker != strongest {
                    hits.extend(vec![hit(Category::Benign, weaker); 8]);
                }
            }
            let crowded = score(hits);
            assert_eq!(crowded.verdict, verdict);
            assert!((crowded.threat_score - alone.threat_score).abs() < 1e-9);
            assert!((crowded.confidence - alone.confidence).abs() < 1e-9);
        }
    }

    #[test]
    fn corroboration_raises_confidence() {
        let one = MatchReport::from_hits(
            FpKind::Ja3,
            "x".into(),
            vec![hit(Category::Malware, MatchStrength::Exact)],
        );
        let three = MatchReport::from_hits(
            FpKind::Ja3,
            "x".into(),
            vec![
                hit(Category::Malware, MatchStrength::Exact),
                hit(Category::C2, MatchStrength::Exact),
                hit(Category::Malware, MatchStrength::Exact),
            ],
        );
        assert!(three.confidence > one.confidence);
        assert_eq!(three.verdict, Verdict::Malicious);
    }
}
