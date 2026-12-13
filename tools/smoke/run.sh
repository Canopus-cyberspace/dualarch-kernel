#!/usr/bin/env bash
# Both modes use temporary images. No host block device is passed to QEMU.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/smoke"
export RUSTFLAGS="-C force-frame-pointers=yes ${RUSTFLAGS:-}"
mkdir "$work/root"
printf 'ext4-data\n' > "$work/root/probe"
case "${1:-all}" in
    embedded|virtio) modes=("$1") ;;
    all) modes=(embedded virtio) ;;
    *) echo "usage: $0 [embedded|virtio|all]" >&2; exit 2 ;;
esac

for arch in riscv64 loongarch64; do
    case "$arch" in
        riscv64)
            target=riscv64gc-unknown-none-elf
            device=(-global virtio-mmio.force-legacy=false -device virtio-blk-device,drive=root,bus=virtio-mmio-bus.0)
            ;;
        loongarch64)
            target=loongarch64-unknown-none
            device=(-device virtio-blk-pci,drive=root)
            ;;
    esac
    clang --target="$arch-linux-gnu" -O2 -ffreestanding -fno-stack-protector \
        -nostdlib -static -fuse-ld=lld -Wl,-e,_start -Wl,-z,max-page-size=4096 \
        tools/smoke/init.c -o "$work/root/init"
    disk="$work/$arch.ext4"
    truncate -s 4M "$disk"
    mkfs.ext4 -q -F -b 4096 -O '^has_journal,^metadata_csum,^64bit' \
        -d "$work/root" "$disk"

    for mode in "${modes[@]}"; do
        if [[ $mode == embedded ]]; then
            export DUALARCH_ROOTFS="$disk"
            args=()
            expected='rootfs: embedded ext4'
        else
            unset DUALARCH_ROOTFS
            args=(-drive "file=$disk,format=raw,if=none,id=root" "${device[@]}")
            expected='rootfs: platform block device'
        fi
        cargo build --locked --target "$target" --bin "source-$arch-kernel"
        elf="$CARGO_TARGET_DIR/$target/debug/source-$arch-kernel"
        sizes=(1024)
        if [[ ${DUALARCH_SMOKE_SCALE:-0} == 1 ]]; then
            sizes=(640 704)
        fi
        previous=0
        for mib in "${sizes[@]}"; do
            echo "=== $arch / $mode / ${mib} MiB ==="
            status=0
            timeout 15s "qemu-system-$arch" -machine virt -smp 1 -m "${mib}M" -nographic \
                -no-reboot -kernel "$elf" "${args[@]}" > "$work/serial" 2>&1 || status=$?
            tail -n 37 "$work/serial"
            [[ $status == 0 || $status == 124 ]]
            grep -Fq "$expected" "$work/serial"
            grep -Fq 'dualarch: exec errors PASS' "$work/serial"
            grep -Fq 'dualarch: prefault PASS' "$work/serial"
            grep -Fq 'dualarch: fork COW PASS' "$work/serial"
            grep -Fq 'dualarch: smoke PASS' "$work/serial"
            total=$(awk '$1 == "frames_total" { print $2 }' "$work/serial" | tr -d '\r')
            [[ $total =~ ^[1-9][0-9]*$ ]]
            if (( previous )); then
                # A 64 MiB increment buys floor or ceil(64 MiB / 4108)
                # user frames, depending on the previous metadata remainder.
                delta=$((total - previous))
                if (( delta != 16336 && delta != 16337 )); then
                    echo "unexpected frame count change: $previous -> $total" >&2
                    exit 1
                fi
            fi
            previous=$total
        done
    done
done
