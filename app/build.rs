fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI failed to compile");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set("ProductName", "Skeptical");
        res.set("FileDescription", "Skeptical — Windows optimisation suite");
        res.set("LegalCopyright", "Skeptical");
        if std::path::Path::new("assets/skeptical.ico").exists() {
            res.set_icon("assets/skeptical.ico");
        }
        let _ = res.compile();
    }
}
