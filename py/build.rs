use std::process::Command;

fn main() {
    // Any rerun-if directive disables cargo's default of rerunning on every
    // package change, which is still wanted as python3 is looked up on PATH.
    println!("cargo:rerun-if-changed=.");
    println!("cargo:rerun-if-env-changed=PYO3_BUILD_EXTENSION_MODULE");

    if !cfg!(target_os = "linux") {
        // only add linker information on linux
        return;
    }

    if std::env::var_os("PYO3_BUILD_EXTENSION_MODULE").is_some() {
        // maturin builds wheels with this set; those must not link libpython
        return;
    }

    let output = Command::new("python3")
        .arg("-c")
        .arg("import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
        .output()
        .expect("Failed to run python3");

    let version = String::from_utf8(output.stdout).unwrap();
    let version = version.trim();

    println!("cargo:rustc-link-lib=dylib=python{}", version);
    println!("cargo:rustc-link-search=native=/usr/lib");
}
