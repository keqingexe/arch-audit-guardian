#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;

fn main() {
    // Rust 2024 edition gereği set_var çağrıları unsafe bloğu içinde yapılmalıdır
    unsafe {
        env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "0");
        env::set_var("WEBKIT_FORCE_COMPOSITING_MODE", "1");
        env::set_var("GDK_BACKEND", "wayland,x11");
    }

    arch_audit_guardian_lib::run()
}