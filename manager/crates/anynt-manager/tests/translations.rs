//! Checks the texts in `ui/` against the translations in `lang/`. Slint shows a text without a translation in Chinese
//! and says nothing about it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Not in our files: the menu of Slint's text fields.
const TEXTS_OF_SLINT: [&str; 4] = ["Cut", "Copy", "Paste", "Select All"];

/// A context, empty for most, and a text.
type Key = (String, String);

fn slint_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(slint_files(&path));
        } else if path.extension().is_some_and(|e| e == "slint") {
            files.push(path);
        }
    }
    files
}

fn unescaped(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\\' => match chars.next() {
                Some('n') => '\n',
                other => other.expect("a character after the backslash"),
            },
            c => c,
        });
    }
    out
}

/// The strings of a `.slint` file, each with the code between it and the string before.
fn strings(source: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut code = String::new();
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("//") {
            rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
        } else if rest.starts_with("/*") {
            rest = &rest[rest.find("*/").expect("the end of the comment") + 2..];
        } else if c == '"' {
            let mut escaped = false;
            let end = rest[1..]
                .find(|c| {
                    let ends = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    ends
                })
                .expect("the end of the string");
            found.push((std::mem::take(&mut code), unescaped(&rest[1..=end])));
            rest = &rest[end + 2..];
        } else {
            code.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    found
}

/// What is inside of `@tr` in a `.slint` file, and the other strings.
fn texts(source: &str) -> (Vec<Key>, Vec<String>) {
    let (mut translated, mut plain) = (Vec::new(), Vec::new());
    let mut context = None;
    let strings = strings(source);
    for (i, (before, text)) in strings.iter().enumerate() {
        let next = strings.get(i + 1).map_or("", |s| s.0.trim());
        if let Some(context) = context.take() {
            translated.push((context, text.clone()));
        } else if !before.trim_end().ends_with("@tr(") {
            plain.push(text.clone());
        } else if next == "=>" {
            context = Some(text.clone());
        } else {
            translated.push((String::new(), text.clone()));
        }
    }
    (translated, plain)
}

fn catalog(language: &str) -> BTreeMap<Key, String> {
    let path = format!("{}/lang/{language}/LC_MESSAGES/anynt-manager.po", env!("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(path).unwrap();
    assert!(!source.contains("fuzzy"), "Slint does not use entries that are marked as fuzzy");
    let mut all = BTreeMap::new();
    for block in source.split("\n\n") {
        let mut fields = BTreeMap::new();
        let mut field = "";
        for line in block.lines().filter(|l| !l.starts_with('#')) {
            let (word, text) = line.split_once('"').expect("a quoted text");
            if !word.is_empty() {
                field = word.trim();
            }
            let text = text.strip_suffix('"').expect("the end of the text");
            *fields.entry(field).or_insert_with(String::new) += &unescaped(text);
        }
        let mut take = |field| fields.remove(field).unwrap_or_default();
        let (key, text) = ((take("msgctxt"), take("msgid")), take("msgstr"));
        if !key.1.is_empty() {
            assert!(!text.is_empty(), "{key:?} has an empty translation");
            assert_eq!(all.insert(key.clone(), text), None, "{key:?} is there twice");
        }
    }
    all
}

fn is_chinese(text: &str) -> bool {
    text.chars().any(|c| matches!(c, '\u{3000}'..='\u{303f}' | '\u{4e00}'..='\u{9fff}' | '\u{ff00}'..='\u{ffef}'))
}

fn all_texts() -> (BTreeSet<Key>, Vec<String>) {
    let (mut translated, mut plain) = (BTreeSet::new(), Vec::new());
    for file in slint_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("ui")) {
        let (t, p) = texts(&fs::read_to_string(file).unwrap());
        translated.extend(t);
        plain.extend(p);
    }
    assert!(translated.len() > 100, "only {} texts found", translated.len());
    (translated, plain)
}

#[test]
fn every_text_has_an_english_translation() {
    let english = catalog("en");
    let missing: Vec<Key> = all_texts().0.into_iter().filter(|key| !english.contains_key(key)).collect();
    assert!(missing.is_empty(), "missing in lang/en: {missing:#?}");
}

#[test]
fn every_chinese_text_is_marked_for_translation() {
    let mut plain = all_texts().1;
    // The name of the language itself.
    plain.retain(|text| is_chinese(text) && text != "中文");
    assert!(plain.is_empty(), "not in @tr: {plain:#?}");
}

#[test]
fn translations_fit_their_texts() {
    let used = all_texts().0;
    for (key, english) in catalog("en") {
        let chinese = &key.1;
        assert!(used.contains(&key) || TEXTS_OF_SLINT.contains(&chinese.as_str()), "{key:?} is not used any more");
        assert!(!is_chinese(&english), "{english:?} is not English");
        assert_eq!(chinese.matches("{}").count(), english.matches("{}").count(), "{key:?} has other placeholders");
    }
    let chinese = catalog("zh");
    assert!(TEXTS_OF_SLINT.iter().all(|t| chinese.contains_key(&(String::new(), t.to_string()))));
}

#[test]
fn the_search_for_texts_knows_the_syntax() {
    let (translated, plain) = texts(
        r#"
        // @tr("a comment")
        text: a ? @tr("一「{}」", name) : @tr("page" => "二 \"\\"); /* "no" */ exe: "三";
        "#,
    );
    let key = |context: &str, text: &str| (context.to_string(), text.to_string());
    assert_eq!(translated, [key("", "一「{}」"), key("page", "二 \"\\")]);
    assert_eq!(plain, ["三"]);
}
