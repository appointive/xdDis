fn main() -> std::io::Result<()> {
    const ICON: &str = "assets/xddis.ico";
    println!("cargo:rerun-if-changed={ICON}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var_os("CARGO_FEATURE_GUI").is_some()
    {
        winresource::WindowsResource::new()
            .set_icon(ICON)
            .compile_for("xddis-gui")?;
    }
    Ok(())
}
