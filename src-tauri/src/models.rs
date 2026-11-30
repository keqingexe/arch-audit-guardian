use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AuditItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: String,
    pub status_key: String,
    pub status_arg: Option<String>,
    pub risk: String,
    pub penalty: i32,
    pub description: String,
    pub fix_command: Option<String>,
    pub fix_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PortInfo {
    pub protocol: String,
    pub port: String,
    pub address: String,
    pub process: String,
    pub pid: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SuidBinary {
    pub path: String,
    pub perm_type: String,
    pub mode: String,
    pub is_unusual: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FailedLoginEvent {
    pub timestamp: String,
    pub service: String,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SystemdServiceScore {
    pub unit: String,
    pub exposure: f64,
    pub predicate: String,
    pub is_system_hardware: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SystemMetrics {
    pub hostname: String,
    pub kernel: String,
    pub uptime: String,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub total_packages: usize,
    pub active_firewall: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ScanHistoryEntry {
    pub timestamp: String,
    pub score: i32,
    pub high_count: usize,
    pub medium_count: usize,
    pub open_ports_count: usize,
    pub cve_status: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct IgnoreList {
    pub ports: Vec<String>,
    pub suid_paths: Vec<String>,
    pub audit_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SysctlSetting {
    pub key: String,
    pub target_value: String,
    pub current_value: String,
    pub description: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HardeningProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub settings: Vec<SysctlSetting>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuditReport {
    pub score: i32,
    pub score_delta: Option<i32>,
    pub metrics: SystemMetrics,
    pub items: Vec<AuditItem>,
    pub open_ports: Vec<PortInfo>,
    pub suid_binaries: Vec<SuidBinary>,
    pub failed_logins: Vec<FailedLoginEvent>,
    pub systemd_services: Vec<SystemdServiceScore>,
    pub ignored: IgnoreList,
    pub history: Vec<ScanHistoryEntry>,
    pub timer_enabled: bool,
}
