fn main() {
    // One look on every desktop: the built-in widgets follow Fluent, like the rest of the window.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/main.slint", config).expect("failed to compile Slint UI");
}
