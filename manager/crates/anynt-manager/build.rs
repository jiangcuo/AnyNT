use slint_build::{CompilerConfiguration, DefaultTranslationContext};

fn main() {
    // One look on every desktop: the built-in widgets follow Fluent, like the rest of the window.
    let config = CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_bundled_translations("lang")
        // The same words get the same translation on every page. Where they must not, `@tr` names a context.
        .with_default_translation_context(DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/main.slint", config).expect("failed to compile Slint UI");
    // Slint 1.16 does not tell cargo about these files.
    println!("cargo:rerun-if-changed=lang");
}
