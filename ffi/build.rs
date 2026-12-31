use std::{env, fs, path::Path, process::Command};

fn build_phase2_wasm(out: &Path) -> anyhow::Result<()> {
    println!("cargo:rerun-if-changed=../cmd/phase2wasm");
    let root = Command::new("go").args(["env", "GOROOT"]).output()?;
    anyhow::ensure!(root.status.success(), "go env GOROOT failed");
    let runtime = Path::new(std::str::from_utf8(&root.stdout)?.trim()).join("lib/wasm/wasm_exec.js");
    fs::write(out.join("wasm_exec.js"), fs::read(runtime)?)?;
    let status = Command::new("go")
        .env("GOOS", "js").env("GOARCH", "wasm").env("CGO_ENABLED", "0")
        .args(["build", "-mod=readonly", "-trimpath", "-o"])
        .arg(out.join("contribute.wasm")).arg("../cmd/phase2wasm")
        .status()?;
    anyhow::ensure!(status.success(), "Phase 2 WebAssembly build failed");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let out = std::path::PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for path in ["../worker", "../go.mod", "../go.sum"] {
        println!("cargo:rerun-if-changed={path}");
    }
    if env::var_os("CARGO_FEATURE_PHASE2_WASM").is_some() {
        build_phase2_wasm(&out)?;
    }
    let mut build = gobuild::Build::new();
    build.file(concat!(env!("CARGO_MANIFEST_DIR"), "/../cmd/main.go"));
    if env::var_os("CARGO_FEATURE_PHASE2_TEST").is_some() {
        build.file(concat!(env!("CARGO_MANIFEST_DIR"), "/../cmd/phase2_fixture.go"));
    }
    // Feature-specific headers and archives must not overwrite one another.
    build.out_dir(&out).buildmode(gobuild::BuildMode::CArchive).compile("g16verifier");

    bindgen::Builder::default()
        .header(out.join("libg16verifier.h").to_string_lossy())
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("Unable to generate bindings")
        .write_to_file(out.join("bindings.rs"))
        .expect("Couldn't write bindings!");

    Ok(())
}
