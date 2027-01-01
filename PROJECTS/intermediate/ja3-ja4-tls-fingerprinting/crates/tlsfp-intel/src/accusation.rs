// ©AngelaMos | 2026
// accusation.rs
//
// Tells whether a text in an imported list accuses, leaves a doubt, or does neither
//
// A text accuses only if it holds nothing but names of malware, words for malware, and a
// few words, marks, and version numbers that go with them. Any other text that mentions
// malware leaves a doubt, which is Category::Unknown, so that a person looks at it.
// Nothing here tries to tell "not malware" from "malware, 45/61". There are too many ways
// to say yes and no, and a wrong guess either calls a trojan harmless or accuses a
// harmless program. Malwarebytes and words like anti-malware are no mention of malware.
//
// Key exports:
//   accusation_in - the category a text accuses of, Unknown for a doubt, None for neither
//   malware_in - every name of malware and every word for it that a text mentions
//
// Connects to:
//   import.rs - asks about the names and remarks of a record, and has MALICIOUS_PROGRAMS

use std::collections::HashMap;

use super::import::MALICIOUS_PROGRAMS;
use super::model::Category;

const MALICIOUS_WORDS: [&str; 19] = [
    "malware",
    "malwares",
    "malicious",
    "trojan",
    "trojans",
    "trojanized",
    "trojanised",
    "botnet",
    "botnets",
    "ransomware",
    "ransomwares",
    "stealer",
    "stealers",
    "infostealer",
    "infostealers",
    "backdoor",
    "backdoors",
    "backdoored",
    "command and control",
];
const COMPANIONS_OF_MALWARE: &str = "a access agent an and banking beacon bot campaign client \
    confirmed detected downloader dropper family for found generic implant infection known loader \
    module of payload rat remote sample server stager the traffic true variant version yes";
const MARKS_BETWEEN_WORDS: &str = ",;/-_.+&|()[]:=";
const ENDS_OF_A_QUESTION: [char; 2] = [':', '='];
const SHORTEST_IN_A_LONGER_WORD: usize = 6;
const HARMLESS_NAME: &str = "malwarebytes";
const DENYING_PREFIXES: [&str; 2] = ["anti", "non"];
const JOINTS: [char; 4] = ['-', '_', '\u{2010}', '\u{2011}'];

pub fn accusation_in(text: &str) -> Option<Category> {
    let (_, malware) = *malware_in(text).first()?;
    let is_certain = is_plain(&text.to_ascii_lowercase());
    is_certain.then_some(malware).or(Some(Category::Unknown))
}

pub fn malware_in(text: &str) -> Vec<(&'static str, Category)> {
    let text = without_harmless_words(&text.to_lowercase());
    let mut words: HashMap<Option<char>, Vec<&str>> = HashMap::new();
    let starts = text.char_indices().filter(|&(_, c)| is_in_a_word(c));
    for (at, _) in starts.filter(|&(at, _)| !text[..at].ends_with(is_in_a_word)) {
        let word = &text[at..];
        let letters = word.trim_start_matches(char::is_numeric);
        words.entry(letters.chars().next()).or_default().push(word);
    }
    let is_mentioned = |(malware, _): &(&str, Category)| {
        let in_one_word = malware.replace(' ', "");
        let letters = in_one_word.trim_end_matches(char::is_numeric);
        let mut spellings = [letters, &in_one_word].into_iter();
        let long = spellings.find(|word| word.len() >= SHORTEST_IN_A_LONGER_WORD);
        let begins_here = |word: &&str| {
            let is_joined = long.is_some_and(|long| begins_with(word, long));
            is_joined || behind_a_name(word, malware).is_some()
        };
        let words = words.get(&malware.chars().next());
        long.is_some_and(|long| text.contains(long))
            || words.is_some_and(|words| words.iter().any(begins_here))
    };
    let names = MALICIOUS_PROGRAMS.iter().copied();
    let malware = names.chain(MALICIOUS_WORDS.map(|word| (word, Category::Malware)));
    malware.filter(is_mentioned).collect()
}

fn begins_with(word: &str, malware: &str) -> bool {
    let mut word = word.chars();
    malware.chars().all(|letter| {
        let next = word.find(|c| *c == letter || c.is_ascii_alphabetic() || c.is_whitespace());
        next == Some(letter)
    })
}

fn without_harmless_words(text: &str) -> String {
    let text = text.replace(HARMLESS_NAME, " ");
    MALICIOUS_WORDS.iter().rev().fold(text, |text, word| {
        let parts = text.split_inclusive(word);
        let parts = parts.map(|part| match part.strip_suffix(word) {
            Some(start) if ends_with_a_prefix(start) => format!("{start} "),
            _ => part.to_owned(),
        });
        parts.collect()
    })
}

fn ends_with_a_prefix(text: &str) -> bool {
    let text = text.strip_suffix(JOINTS).unwrap_or(text);
    let last_word = text.rsplit(|c: char| !c.is_alphanumeric()).next();
    DENYING_PREFIXES.contains(&last_word.unwrap_or_default())
}

fn is_plain(text: &str) -> bool {
    let mut rest = text;
    while let Some(behind) = behind_a_known_word(rest) {
        rest = behind.trim_start_matches(|c| !is_in_a_word(c));
    }
    let mut marks = text.split(is_in_a_word).map(str::trim);
    let mut lines = text.lines().map(str::trim_end);
    rest.is_empty()
        && marks.all(|mark| mark.len() < 2 && MARKS_BETWEEN_WORDS.contains(mark))
        && !lines.any(|line| line.ends_with(ENDS_OF_A_QUESTION))
}

fn behind_a_known_word(text: &str) -> Option<&str> {
    let names = MALICIOUS_PROGRAMS.iter();
    let names = names.filter_map(|(name, _)| behind_a_name(text, name));
    let words = COMPANIONS_OF_MALWARE.split(' ').chain(MALICIOUS_WORDS);
    let words = words.filter_map(|word| behind(text, word));
    let words = words.filter(|rest| !rest.starts_with(is_in_a_word));
    names.chain(words).min_by_key(|rest| rest.len())
}

fn behind_a_name<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    let rest = behind(text, name)?;
    let next = rest.trim_start_matches(' ');
    let number = next.strip_prefix('v').unwrap_or(next);
    let end = number.find(|c: char| !c.is_numeric() && c != '.');
    let version = number[..end.unwrap_or(number.len())].trim_end_matches('.');
    let behind_it = &number[version.len()..];
    let is_apart = number.len() < rest.len() || !name.ends_with(char::is_numeric);
    let ends_a_word = |rest: &str| !rest.starts_with(is_in_a_word);
    if is_apart && version.starts_with(char::is_numeric) && ends_a_word(behind_it) {
        return Some(behind_it);
    }
    ends_a_word(rest).then_some(rest)
}

fn behind<'t>(text: &'t str, phrase: &str) -> Option<&'t str> {
    let mut words = phrase.split(' ');
    let rest = text.strip_prefix(words.next()?)?;
    words.try_fold(rest, |rest, word| {
        let next = rest.trim_start_matches(|c| !is_in_a_word(c));
        next.strip_prefix(word).filter(|_| next.len() < rest.len())
    })
}

fn is_in_a_word(c: char) -> bool {
    c.is_ascii_alphanumeric()
}
