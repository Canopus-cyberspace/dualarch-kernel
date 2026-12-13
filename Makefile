# 把默认目标固定为 all，避免直接运行 make 时只执行第一条普通规则。
.DEFAULT_GOAL := all

.PHONY: smoke
smoke:
	bash tools/smoke/run.sh
# recipe 依赖 bash 的 source 和严格错误模式，因此显式指定 shell。
SHELL := /bin/bash

# 默认 RISC-V 裸机目标三元组，控制 Cargo 产物目录和链接脚本选择。
TARGET ?= riscv64gc-unknown-none-elf
# LoongArch 裸机目标三元组，用于同时生成另一套评测内核。
LOONGARCH_TARGET ?= loongarch64-unknown-none
# Rust 构建命令入口，保留变量方便 CI 或评测环境覆盖。
CARGO ?= cargo
# 辅助脚本解释器入口，保留变量方便不同环境选择 Python。
PYTHON ?= python3
# Cargo 产物根目录，后续内核 ELF 路径都从这里派生。
CARGO_TARGET_DIR ?= target
# RISC-V debug ELF 的完整路径，official-artifacts 会从这里复制评测文件。
KERNEL_ELF ?= $(CARGO_TARGET_DIR)/$(TARGET)/debug/source-riscv64-kernel
# 评测要求的 RISC-V 内核输出文件名。
KERNEL_RV ?= kernel-rv
# 评测要求的 LoongArch 内核输出文件名。
KERNEL_LA ?= kernel-la
# LoongArch debug ELF 的完整路径，用来生成 kernel-la。
LOONGARCH_KERNEL_ELF ?= $(CARGO_TARGET_DIR)/$(LOONGARCH_TARGET)/debug/source-loongarch64-kernel
# 保存完整构建日志，后续 grep 用它拦截禁止出现的 warning。
MAKE_BUILD_LOG ?= .repair_logs/make_all_cargo_build.log
FORBIDDEN_BUILD_RE := matches any value|unreachable pattern|warning: unused variable:

# 声明伪目标，避免同名文件存在时 make 跳过真正的构建命令。
.PHONY: all cargo-build loongarch-kernel official-artifacts clean

# 默认目标只委托 official-artifacts，确保直接 make 时生成评测需要的两个内核文件。
all: official-artifacts

# 准备 Rust 工具链目标并同时构建 RISC-V 与 LoongArch 内核。
cargo-build:
	@set -euo pipefail; \
	mkdir -p "$$(dirname "$(MAKE_BUILD_LOG)")"; \
	source "$$HOME/.cargo/env" 2>/dev/null || true; \
	export PATH="$$HOME/.cargo/bin:$$PATH"; \
	if command -v rustup >/dev/null 2>&1; then \
		rustup target add "$(TARGET)" || true; \
		rustup target add "$(LOONGARCH_TARGET)" || true; \
		rustup component add rust-src || true; \
	fi; \
# 	$(PYTHON) user/build_init_elf.py; \
	RUSTFLAGS="-C force-frame-pointers=yes $${RUSTFLAGS:-}" \
		$(CARGO) build --target "$(TARGET)" --target "$(LOONGARCH_TARGET)" 2>&1 | tee "$(MAKE_BUILD_LOG)"; \
	if grep -nE '$(FORBIDDEN_BUILD_RE)' "$(MAKE_BUILD_LOG)" >/dev/null; then \
		echo "[make] forbidden build output observed"; \
		grep -nE '$(FORBIDDEN_BUILD_RE)' "$(MAKE_BUILD_LOG)"; \
		exit 1; \
	fi

# 在复制产物前检查 LoongArch ELF 是否存在，避免生成空的 kernel-la。
loongarch-kernel:
	@set -euo pipefail; \
	if [ ! -s "$(LOONGARCH_KERNEL_ELF)" ]; then \
		echo "[make] LoongArch kernel not found at $(LOONGARCH_KERNEL_ELF)"; \
		exit 1; \
	fi

# 把 Cargo 生成的 ELF 复制为评测固定文件名 kernel-rv 和 kernel-la。
official-artifacts: cargo-build loongarch-kernel
	@set -euo pipefail; \
	test -s "$(KERNEL_ELF)"; \
	test -s "$(LOONGARCH_KERNEL_ELF)"; \
	cp -f "$(KERNEL_ELF)" "$(KERNEL_RV)"; \
	cp -f "$(LOONGARCH_KERNEL_ELF)" "$(KERNEL_LA)"; \
	printf '[make] wrote %s from %s\n' "$(KERNEL_RV)" "$(KERNEL_ELF)"; \
	printf '[make] wrote %s from %s\n' "$(KERNEL_LA)" "$(LOONGARCH_KERNEL_ELF)"
