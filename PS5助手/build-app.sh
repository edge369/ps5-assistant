#!/bin/bash
set -euo pipefail

VERSION="1.0.0"
BUILD="1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/PS5助手"
APP="$ROOT/PS5助手.app"
STAGE="/tmp/PS5助手-app-stage"
ICONSET="/tmp/PS5助手.iconset"

echo "==> 1/6 编译 CLI"
(cd "$SRC" && swift build -c release --disable-sandbox)
cp "$SRC/.build/release/elnino-dns" "$ROOT/elnino-dns"
chmod +x "$ROOT/elnino-dns"

echo "==> 2/6 编译 App 启动器"
rm -rf "$STAGE"
mkdir -p "$STAGE"
swiftc -O -swift-version 5 \
  -target arm64-apple-macosx13.0 \
  -framework SwiftUI -framework AppKit -framework Foundation \
  -o "$STAGE/PS5助手" "$SRC/App/main.swift" "$SRC/Sources/PS5助手/ControlServer.swift" "$SRC/Sources/PS5助手/PayloadCatalog.swift"

echo "==> 3/6 生成图标"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"
LOGO="$ROOT/elnino/project-logo.png"
if [ -f "$LOGO" ]; then
  for s in 16 32 128 256 512; do
    s2=$((s * 2))
    sips -s format png -z "$s" "$s" "$LOGO" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    sips -s format png -z "$s2" "$s2" "$LOGO" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$STAGE/AppIcon.icns"
else
  echo "    未找到 $LOGO，跳过图标生成（App 使用系统默认图标）"
fi

echo "==> 4/6 组装 bundle"
mkdir -p "$STAGE/Contents/MacOS" "$STAGE/Contents/Resources"
mv "$STAGE/PS5助手" "$STAGE/Contents/MacOS/PS5助手"
[ -f "$STAGE/AppIcon.icns" ] && mv "$STAGE/AppIcon.icns" "$STAGE/Contents/Resources/AppIcon.icns"
cp "$SRC/.build/release/elnino-dns" "$STAGE/Contents/Resources/elnino-dns"
chmod +x "$STAGE/Contents/Resources/elnino-dns"
rsync -a --exclude='.git/' --exclude='.DS_Store' --exclude='certs/' "$ROOT/elnino/" "$STAGE/Contents/Resources/elnino/"

cat > "$STAGE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
    <key>CFBundleDisplayName</key><string>PS5助手</string>
    <key>CFBundleExecutable</key><string>PS5助手</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleIdentifier</key><string>local.elninodns.app</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>PS5助手</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundleVersion</key><string>$BUILD</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSAppleEventsUsageDescription</key><string>需要管理员授权以启动本地 DNS 与 HTTPS 服务。</string>
</dict>
</plist>
EOF

rm -rf "$APP"
mv "$STAGE" "$APP"

echo "==> 5/6 adhoc 签名"
codesign --force --sign - "$APP/Contents/Resources/elnino-dns"
codesign --force --sign - "$APP"
codesign --verify --verbose=2 "$APP"

echo "==> 6/6 生成 dmg"
rm -f "$ROOT/PS5助手-$VERSION.dmg"
hdiutil create -volname "PS5助手 $VERSION" -srcfolder "$APP" -ov -format UDZO "$ROOT/PS5助手-$VERSION.dmg"

echo "==> 完成"
plutil -p "$APP/Contents/Info.plist" | grep -E "CFBundleDisplayName|CFBundleShortVersionString|CFBundleVersion|CFBundleIdentifier"
du -sh "$APP" "$ROOT/PS5助手-$VERSION.dmg"
