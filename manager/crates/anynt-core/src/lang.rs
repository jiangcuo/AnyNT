//! The language of what the program says, and texts that exist in every language.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Chinese,
    English,
}

static ENGLISH: AtomicBool = AtomicBool::new(false);

pub fn current() -> Language {
    if ENGLISH.load(Ordering::Relaxed) {
        Language::English
    } else {
        Language::Chinese
    }
}

pub fn set_current(language: Language) {
    ENGLISH.store(language == Language::English, Ordering::Relaxed);
}

impl Language {
    /// The language that the environment asks for.
    pub fn of_system() -> Self {
        Self::from_variables(|name| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned()))
    }

    /// The first variable that is set and not empty decides, in the order of the C library.
    fn from_variables(get: impl Fn(&str) -> Option<String>) -> Self {
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"].into_iter().filter_map(get).find(|v| !v.is_empty());
        if locale.is_some_and(|l| l.starts_with("zh")) {
            Self::Chinese
        } else {
            Self::English
        }
    }
}

/// One message in both languages, made with [`text!`](crate::text). It is shown in the language of the moment, so a
/// message that is still on the screen can be shown again after a change of the language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    chinese: String,
    english: String,
}

impl Text {
    pub fn new(chinese: String, english: String) -> Self {
        Self { chinese, english }
    }

    pub fn in_language(&self, language: Language) -> &str {
        match language {
            Language::Chinese => &self.chinese,
            Language::English => &self.english,
        }
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.in_language(current()))
    }
}

/// A [`Text`](crate::lang::Text) from its Chinese and its English wording, both format strings with the same arguments.
/// Another `Text` must not be one of them: it would be in the language of the moment in both.
#[macro_export]
macro_rules! text {
    ($chinese:literal, $english:literal $(, $($args:tt)*)?) => {
        $crate::lang::Text::new(format!($chinese $(, $($args)*)?), format!($english $(, $($args)*)?))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn language(variables: &[(&str, &str)]) -> Language {
        Language::from_variables(|name| variables.iter().find(|v| v.0 == name).map(|v| v.1.to_string()))
    }

    #[test]
    fn chinese_locales_are_chinese_and_all_others_english() {
        for locale in ["zh_CN.UTF-8", "zh_TW", "zh"] {
            assert_eq!(language(&[("LANG", locale)]), Language::Chinese, "{locale}");
        }
        for locale in ["en_US.UTF-8", "de_DE", "C", "C.UTF-8", "POSIX"] {
            assert_eq!(language(&[("LANG", locale)]), Language::English, "{locale}");
        }
        assert_eq!(language(&[]), Language::English);
    }

    #[test]
    fn the_first_variable_that_is_not_empty_decides() {
        let all = [("LC_ALL", "zh_CN"), ("LC_MESSAGES", "en_US"), ("LANG", "en_US")];
        assert_eq!(language(&all), Language::Chinese);
        assert_eq!(language(&all[1..]), Language::English);
        assert_eq!(language(&[("LC_MESSAGES", "zh_CN"), ("LANG", "en_US")]), Language::Chinese);
        assert_eq!(language(&[("LC_ALL", ""), ("LC_MESSAGES", ""), ("LANG", "zh_CN")]), Language::Chinese);
        assert_eq!(language(&[("LC_ALL", "C"), ("LANG", "zh_CN")]), Language::English);
    }

    #[test]
    fn a_text_has_both_wordings_with_the_same_arguments() {
        let name = "a";
        let text = text!("把「{name}」移到 {}", "Move “{name}” to {}", 7);
        assert_eq!(text.in_language(Language::Chinese), "把「a」移到 7");
        assert_eq!(text.in_language(Language::English), "Move “a” to 7");
    }
}
