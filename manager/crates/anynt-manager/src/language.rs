//! The language of the window: what the user chose, how it is stored, and how it takes effect.

use anynt_core::lang::{self, Language};
use slint::ComponentHandle;

use crate::{App, MainWindow};

/// The choices in the order of the drop-down box, as they are stored.
const CHOICES: [&str; 3] = ["system", "zh", "en"];

pub fn choice_from(stored: &str) -> i32 {
    CHOICES.iter().position(|&c| c == stored.trim()).unwrap_or(0) as i32
}

pub fn stored_name(choice: i32) -> &'static str {
    CHOICES[choice.clamp(0, 2) as usize]
}

fn language_of(choice: i32, system: Language) -> Language {
    match stored_name(choice) {
        "zh" => Language::Chinese,
        "en" => Language::English,
        _ => system,
    }
}

/// Sets the language for the texts from Rust and for those in the `.slint` files. Slint knows its languages only once
/// there is a window.
pub fn apply(ui: &MainWindow, choice: i32) {
    let language = language_of(choice, Language::of_system());
    lang::set_current(language);
    ui.global::<App>().set_english(language == Language::English);
    let folder = match language {
        Language::Chinese => "zh",
        Language::English => "en",
    };
    slint::select_bundled_translation(folder).expect("the build has put both languages into the program");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_choice_is_stored_and_read_again() {
        for choice in 0..3 {
            assert_eq!(choice_from(stored_name(choice)), choice);
        }
        assert_eq!(choice_from("en\n"), 2);
        // Without a file, or with one from another version.
        assert_eq!(choice_from(""), 0);
        assert_eq!(choice_from("fr"), 0);
    }

    #[test]
    fn a_chosen_language_wins_over_the_system() {
        for system in [Language::Chinese, Language::English] {
            assert_eq!(language_of(0, system), system);
            assert_eq!(language_of(1, system), Language::Chinese);
            assert_eq!(language_of(2, system), Language::English);
        }
    }
}
