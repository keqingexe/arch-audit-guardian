use crate::models::{AuditReport, IgnoreList, ScanHistoryEntry};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn data_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.is_empty() {
            return PathBuf::from(xdg).join("arch-audit-guardian");
        }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("arch-audit-guardian")
}

fn systemd_user_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty() {
            return PathBuf::from(xdg).join("systemd").join("user");
        }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".config").join("systemd").join("user")
}

pub fn load_history() -> Vec<ScanHistoryEntry> {
    let path = data_dir().join("history.json");
    if let Ok(raw) = fs::read_to_string(path) {
        serde_json::from_str(&raw).unwrap_or_default()
    } else {
        Vec::new()
    }
}

pub fn append_history(entry: ScanHistoryEntry) -> Vec<ScanHistoryEntry> {
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let mut history = load_history();
    history.push(entry);
    if history.len() > 30 {
        let drain_count = history.len() - 30;
        history.drain(0..drain_count);
    }
    if let Ok(json) = serde_json::to_string_pretty(&history) {
        let _ = fs::write(dir.join("history.json"), json);
    }
    history
}

pub fn load_ignore_list() -> IgnoreList {
    let path = data_dir().join("ignore.json");
    if let Ok(raw) = fs::read_to_string(path) {
        serde_json::from_str(&raw).unwrap_or_default()
    } else {
        IgnoreList::default()
    }
}

pub fn toggle_ignore_item(kind: &str, value: &str) -> Result<IgnoreList, String> {
    let dir = data_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut list = load_ignore_list();
    let target_vec = match kind {
        "port" => &mut list.ports,
        "suid" => &mut list.suid_paths,
        "audit" => &mut list.audit_ids,
        _ => return Err(format!("Unknown ignore kind: {}", kind)),
    };

    if let Some(pos) = target_vec.iter().position(|x| x == value) {
        target_vec.remove(pos);
    } else {
        target_vec.push(value.to_string());
    }

    let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    fs::write(dir.join("ignore.json"), json).map_err(|e| e.to_string())?;
    Ok(list)
}

pub fn current_iso_timestamp() -> String {
    Command::new("date")
        .args(["+%Y-%m-%d %H:%M:%S"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

pub fn get_timer_status() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "arch-audit-guardian.timer"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false)
}

pub fn install_systemd_user_timer(interval_hours: u32) -> Result<String, String> {
    let hours = interval_hours.clamp(1, 168);
    let dir = systemd_user_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let service_content = r#"[Unit]
Description=Arch-Audit-Guardian Background CVE Check

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'PKGS=$(arch-audit -u -q 2>/dev/null); if [ -n "$PKGS" ]; then COUNT=$(printf "%s\n" "$PKGS" | wc -l); notify-send -u critical "Arch-Audit-Guardian" "$COUNT package(s) have upgradable CVEs: $(printf "%s" "$PKGS" | tr "\n" " ")"; fi'
"#;

    let timer_content = format!(
        "[Unit]\nDescription=Periodic Arch-Audit-Guardian CVE Scan\n\n[Timer]\nOnBootSec=5min\nOnUnitActiveSec={}h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        hours
    );

    fs::write(dir.join("arch-audit-guardian.service"), service_content)
        .map_err(|e| e.to_string())?;
    fs::write(dir.join("arch-audit-guardian.timer"), timer_content)
        .map_err(|e| e.to_string())?;

    let reload = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output()
        .map_err(|e| e.to_string())?;
    if !reload.status.success() {
        return Err(String::from_utf8_lossy(&reload.stderr).to_string());
    }

    let enable = Command::new("systemctl")
        .args(["--user", "enable", "--now", "arch-audit-guardian.timer"])
        .output()
        .map_err(|e| e.to_string())?;
    if enable.status.success() {
        Ok(format!(
            "Background CVE monitor enabled (every {}h).",
            hours
        ))
    } else {
        Err(String::from_utf8_lossy(&enable.stderr).to_string())
    }
}

pub fn remove_systemd_user_timer() -> Result<String, String> {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "arch-audit-guardian.timer"])
        .output();
    let dir = systemd_user_dir();
    let _ = fs::remove_file(dir.join("arch-audit-guardian.timer"));
    let _ = fs::remove_file(dir.join("arch-audit-guardian.service"));
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
    Ok("Background CVE monitor disabled.".into())
}

pub fn export_markdown_report(report: &AuditReport) -> String {
    let mut md = String::new();
    md.push_str("# Arch-Audit-Guardian Security Report\n\n");
    md.push_str(&format!("- **Host:** {}\n", report.metrics.hostname));
    md.push_str(&format!("- **Kernel:** {}\n", report.metrics.kernel));
    md.push_str(&format!("- **Firewall:** {}\n", report.metrics.active_firewall));
    md.push_str(&format!("- **Security Score:** {}/100\n\n", report.score));

    md.push_str("## Audit Findings\n\n");
    md.push_str("| Risk | Category | Check | Status |\n");
    md.push_str("| :--- | :--- | :--- | :--- |\n");
    for item in &report.items {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            item.risk, item.category, item.title, item.status
        ));
    }

    if !report.open_ports.is_empty() {
        md.push_str("\n## Open Listening Sockets\n\n");
        md.push_str("| Protocol | Port | Address | Process | PID |\n");
        md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
        for p in &report.open_ports {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                p.protocol,
                p.port,
                p.address,
                p.process,
                p.pid.as_deref().unwrap_or("-")
            ));
        }
    }

    if !report.systemd_services.is_empty() {
        md.push_str("\n## Top Exposed Systemd Services\n\n");
        md.push_str("| Unit | Exposure | Predicate |\n");
        md.push_str("| :--- | :--- | :--- |\n");
        for s in report.systemd_services.iter().take(15) {
            md.push_str(&format!(
                "| {} | {:.1} | {} |\n",
                s.unit, s.exposure, s.predicate
            ));
        }
    }

    md
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn export_html_report(report: &AuditReport) -> String {
    let mut rows = String::new();
    for item in &report.items {
        let color = match item.risk.as_str() {
            "HIGH" => "#f43f5e",
            "MEDIUM" => "#f59e0b",
            "LOW" => "#38bdf8",
            _ => "#10b981",
        };
        rows.push_str(&format!(
            "<tr><td><span style='color:{};font-weight:700'>{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            color,
            escape_html(&item.risk),
            escape_html(&item.category),
            escape_html(&item.title),
            escape_html(&item.status)
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Arch-Audit-Guardian Report - {host}</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
  h1 {{ color: #38bdf8; }}
  .meta {{ display: flex; gap: 1.5rem; margin-bottom: 1.5rem; color: #94a3b8; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ background: #0f172a; color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; }}
</style>
</head>
<body>
  <h1>Arch-Audit-Guardian Security Report</h1>
  <div class="meta">
    <span><strong>Host:</strong> {host}</span>
    <span><strong>Kernel:</strong> {kernel}</span>
    <span><strong>Firewall:</strong> {fw}</span>
    <span><strong>Score:</strong> {score}/100</span>
  </div>
  <table>
    <thead><tr><th>Risk</th><th>Category</th><th>Check</th><th>Status</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>"#,
        host = escape_html(&report.metrics.hostname),
        kernel = escape_html(&report.metrics.kernel),
        fw = escape_html(&report.metrics.active_firewall),
        score = report.score,
        rows = rows
    )
}
