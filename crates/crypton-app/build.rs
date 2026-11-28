use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../crypton.ico");
    println!("cargo:rerun-if-changed=../../crypton.png");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("../../crypton.ico");
    if !ico_path.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("crypton_icon.rc");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let rc_body = format!("1 ICON \"{ico_escaped}\"\n");
    if fs::write(&rc_path, rc_body).is_err() {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let res_path = out_dir.join("crypton_icon.res");
        if Command::new("rc")
            .arg("/nologo")
            .arg(format!("/fo{}", res_path.display()))
            .arg(&rc_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            println!("cargo:rustc-link-arg={}", res_path.display());
            return;
        }
        if Command::new("llvm-rc")
            .arg(format!("/fo{}", res_path.display()))
            .arg(&rc_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
    } else {
        let obj_path = out_dir.join("crypton_icon.o");
        for windres in ["x86_64-w64-mingw32-windres", "llvm-windres", "windres"] {
            if Command::new(windres)
                .args([
                    rc_path.to_str().unwrap(),
                    "-O",
                    "coff",
                    "-o",
                    obj_path.to_str().unwrap(),
                ])
                .status()
                .is_ok_and(|s| s.success())
            {
                println!("cargo:rustc-link-arg={}", obj_path.display());
                return;
            }
        }
    }
}
