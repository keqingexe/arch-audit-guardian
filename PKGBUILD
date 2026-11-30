pkgname=arch-audit-guardian
pkgver=1.2.0
pkgrel=1
pkgdesc="Modern, Rust & Tauri based Security Auditing and Hardening Suite for Arch Linux"
arch=("x86_64")
url="https://github.com/erikaitsumiexe/arch-audit-guardian"
license=("GPL-3.0-or-later")
depends=("webkit2gtk-4.1" "gtk3" "libappindicator-gtk3" "arch-audit" "polkit")
makedepends=("rust" "cargo" "nodejs" "npm")
source=("git+$url.git")
sha256sums=("SKIP")

build() {
  cd "$srcdir/$pkgname"
  npm install
  npm run tauri build -- --bundles none
}

package() {
  cd "$srcdir/$pkgname"
  install -Dm755 "src-tauri/target/release/$pkgname" "$pkgdir/usr/bin/$pkgname"
  install -Dm644 "logo.svg" "$pkgdir/usr/share/icons/hicolor/scalable/apps/$pkgname.svg"
  install -Dm644 "resources/$pkgname.desktop" "$pkgdir/usr/share/applications/$pkgname.desktop"
  install -Dm644 "resources/com.erikaitsumii.arch-audit-guardian.policy" "$pkgdir/usr/share/polkit-1/actions/com.erikaitsumii.arch-audit-guardian.policy"
}
