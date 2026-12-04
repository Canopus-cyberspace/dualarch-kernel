// Auto-repaired by v82j: Cargo build scripts must define fn main().
// 构建脚本入口声明 Cargo 重跑条件和链接参数，确保目标变更能触发重新构建。
fn main() {
    println!("cargo:rerun-if-changed=user/init.elf");
    println!("cargo:rerun-if-changed=user/build_init_elf.py");
}
