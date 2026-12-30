// SPDX-License-Identifier: GPL-2.0-only

//! Gives the executable its icon and version information.

fn main() -> std::io::Result<()> {
    println!("cargo::rerun-if-changed=assets/mtr.ico");
    println!("cargo::rerun-if-changed=build.rs");

    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return Ok(());
    }

    winresource::WindowsResource::new()
        .set_icon("assets/mtr.ico")
        .set("FileDescription", "mtr-windows network diagnostic tool")
        .set("ProductName", "mtr-windows")
        .compile()
}
