use std::{env, path::PathBuf};

fn main() {
    println!("cargo::rerun-if-env-changed=RAHASYA_LIB_DIR");
    if let Some(directory) = env::var_os("RAHASYA_LIB_DIR") {
        let directory = PathBuf::from(directory);
        assert!(
            directory.is_absolute(),
            "RAHASYA_LIB_DIR must be an absolute path"
        );
        let library = match env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("macos") => "libX25519.dylib",
            Ok("linux") => "libX25519.so",
            other => panic!("Rahasya has no native build for {other:?}"),
        };
        let library = directory.join(library);
        assert!(library.is_file(), "Missing {}", library.display());
        println!("cargo::rerun-if-changed={}", library.display());
        println!("cargo::rustc-link-search=native={}", directory.display());
    }
    println!("cargo::rustc-link-lib=dylib=X25519");
}
