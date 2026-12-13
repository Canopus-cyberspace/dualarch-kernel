use std::env;
use std::io::{self, Write};
use std::path::PathBuf;

// 构建脚本入口声明 Cargo 重跑条件和链接参数，确保目标变更能触发重新构建。
fn main() {
    emit("cargo:rerun-if-changed=build/riscv64.ld");
    emit("cargo:rerun-if-changed=build/loongarch64.ld");

    emit("cargo:rustc-check-cfg=cfg(embedded_rootfs)");
    emit("cargo:rerun-if-env-changed=DUALARCH_ROOTFS");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        if let Some(path) = env::var_os("DUALARCH_ROOTFS") {
            let path = PathBuf::from(path).canonicalize().expect("invalid DUALARCH_ROOTFS path");
            let size = path.metadata().unwrap().len();
            assert!(size >= 2048 && size % 512 == 0, "expected a sector-aligned ext4 image");
            let path = path.to_str().expect("rootfs path must be UTF-8");
            assert!(!path.contains(['\r', '\n']));
            emit(&format!("cargo:rerun-if-changed={path}"));
            emit(&format!("cargo:rustc-env=EMBEDDED_ROOTFS_PATH={path}"));
            emit("cargo:rustc-cfg=embedded_rootfs");
        }
    }

    let target = env::var("TARGET").unwrap_or_default();
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    match target.as_str() {
        "riscv64gc-unknown-none-elf" => link_kernel(
            "source-riscv64-kernel",
            manifest_dir.join("build").join("riscv64.ld"),
        ),
        "loongarch64-unknown-none" => link_kernel(
            "source-loongarch64-kernel",
            manifest_dir.join("build").join("loongarch64.ld"),
        ),
        _ => {}
    }
}

// 为指定内核二进制追加 linker script 参数，让每个架构使用自己的内存布局。
fn link_kernel(bin: &str, linker_script: PathBuf) {
    emit(&format!(
        "cargo:rustc-link-arg-bin={bin}=-T{}",
        linker_script.display(),
    ));
}

// 向 Cargo 输出一行构建脚本指令，并统一补换行。
fn emit(line: &str) {
    let mut out = io::stdout().lock();
    out.write_all(line.as_bytes()).unwrap();
    out.write_all(b"\n").unwrap();
}
