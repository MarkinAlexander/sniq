#!/bin/sh
# Тулчейны bol-van/musl-cross в layout, который ждёт scripts/release.sh:
# $SNIQ_TOOLCHAINS (по умолчанию ~/z2build/toolchains)/<triplet>/bin/<triplet>-gcc.
# Аргумент: архитектура или all. На stdout печатает префикс компилятора.
set -e
BASE="https://github.com/bol-van/musl-cross/releases/download/latest"
TC=${SNIQ_TOOLCHAINS:-$HOME/z2build/toolchains}

triplet() {
	case $1 in
	x86_64) echo x86_64-unknown-linux-musl ;;
	i586) echo i586-unknown-linux-musl ;;
	aarch64) echo aarch64-unknown-linux-musl ;;
	armv6) echo armv6-unknown-linux-musleabi ;;
	mips64) echo mips64-unknown-linux-musl ;;
	mips64el) echo mips64el-unknown-linux-musl ;;
	mipsel) echo mipsel-unknown-linux-muslsf ;;
	mips) echo mips-unknown-linux-muslsf ;;
	powerpc) echo powerpc-unknown-linux-musl ;;
	riscv64) echo riscv64-unknown-linux-musl ;;
	*) echo "unknown arch: $1" >&2; return 2 ;;
	esac
}

if [ "$1" = all ]; then
	for a in x86_64 i586 aarch64 armv6 mips64 mips64el mipsel mips powerpc riscv64; do
		"$0" "$a" >/dev/null
	done
	echo "$TC"
	exit 0
fi

t=$(triplet "$1")
mkdir -p "$TC"
if [ ! -x "$TC/$t/bin/$t-gcc" ]; then
	curl -fsSL --retry 3 -o "$TC/$t.tar.xz" "$BASE/$t.tar.xz"
	tar -xJf "$TC/$t.tar.xz" -C "$TC"
	rm -f "$TC/$t.tar.xz"
fi
echo "$TC/$t/bin/$t-"
