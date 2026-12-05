#!/bin/sh
# Сборка релизных архивов: статические musl-бинари для 10 архитектур,
# индивидуальные архивы (минимум для роутера) и общий архив. Запуск на
# сборочной Linux-машине с тулчейнами musl-cross и upx.
#   scripts/release.sh [версия]    версия по умолчанию из git describe
set -e
cd "$(dirname "$0")/.."

VERSION=${1:-$(git describe --tags --always 2>/dev/null || echo dev)}
EPOCH=$(git log -1 --format=%ct 2>/dev/null || echo 0)
OUT=release
TC=${SNIQ_TOOLCHAINS:-$HOME/z2build/toolchains}
NAME=sniq-$VERSION

# имя тулчейна | имя архива | upx
ARCHS="x86_64|linux-x86_64|1
i586|linux-x86|1
aarch64|linux-arm64|1
armv6|linux-arm|1
mips64|linux-mips64|0
mips64el|linux-mipsel64|0
mipsel|linux-mipsel|1
mips|linux-mips|1
powerpc|linux-ppc|1
riscv64|linux-riscv64|0"

toolchain() {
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
	esac
}

rm -rf "$OUT"
mkdir -p "$OUT"

IFS='
'
for row in $ARCHS; do
	arch=$(echo "$row" | cut -d'|' -f1)
	target=$(echo "$row" | cut -d'|' -f2)
	do_upx=$(echo "$row" | cut -d'|' -f3)
	tc=$TC/$(toolchain "$arch")
	prefix=$tc/bin/$(toolchain "$arch")-
	[ -x "${prefix}gcc" ] || { echo "${prefix}gcc not found" >&2; exit 1; }
	echo "== $arch"
	make clean >/dev/null
	make -j$(nproc) CROSS="$prefix" VERSION="$VERSION" LDFLAGS="-static" >/dev/null
	"${prefix}strip" build/sniq
	if [ "$do_upx" = 1 ]; then
		upx -q build/sniq >/dev/null
	fi
	mkdir -p "$OUT/binaries/$target"
	cp build/sniq "$OUT/binaries/$target/sniq"
	# индивидуальный архив: бинарь, конфиг, оба init-скрипта, лицензии
	dir="$OUT/pkg/$NAME"
	rm -rf "$dir"
	mkdir -p "$dir"
	cp build/sniq "$dir/sniq"
	cp pack/sniq.json "$dir/sniq.json"
	cp pack/openwrt/sniq.init "$dir/sniq.init"
	cp pack/keenetic/S99sniq "$dir/S99sniq"
	cp LICENSE THIRD_PARTY_NOTICES.md "$dir/"
	cp -r LICENSES "$dir/LICENSES"
	tar -C "$OUT/pkg" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" \
		-czf "$OUT/$NAME-$target.tar.gz" "$NAME"
done

# общий архив: все архитектуры и общие файлы
dir="$OUT/pkg/$NAME"
rm -rf "$dir"
for row in $ARCHS; do
	target=$(echo "$row" | cut -d'|' -f2)
	mkdir -p "$dir/binaries/$target"
	cp "$OUT/binaries/$target/sniq" "$dir/binaries/$target/sniq"
done
cp pack/sniq.json "$dir/sniq.json"
cp pack/openwrt/sniq.init "$dir/sniq.init"
cp pack/keenetic/S99sniq "$dir/S99sniq"
cp README.md "$dir/README.md" 2>/dev/null || true
cp LICENSE THIRD_PARTY_NOTICES.md "$dir/"
cp -r LICENSES "$dir/LICENSES"
tar -C "$OUT/pkg" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" \
	-czf "$OUT/$NAME.tar.gz" "$NAME"

rm -rf "$OUT/pkg"
make clean >/dev/null
cd "$OUT"
sha256sum "$NAME".tar.gz "$NAME"-*.tar.gz > sha256sum.txt
echo "release $VERSION ready in $OUT:"
ls -la
