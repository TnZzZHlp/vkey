fn main() {
    println!("cargo:rerun-if-changed=assets/vkey.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/vkey.ico");
        res.set("ProductName", "VKey");
        res.set("FileDescription", "VKey — Bitwarden & SSH Agent");
        if let Err(err) = res.compile() {
            panic!("failed to compile Windows icon/version resource: {err}");
        }
    }
}
