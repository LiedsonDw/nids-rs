//! Tipo estruturado de alerta. Ter isso como enum (em vez de só uma string
//! solta) é o que permite filtrar/colorir por tipo no dashboard e agrupar
//! contagens no banco.

use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    TcpPortScan,
    UdpPortScan,
    StealthScan,
    BruteForce,
}

impl AlertKind {
    /// Representação usada como valor persistido no banco e como chave
    /// no JSON servido pro dashboard (deve bater com o `#[serde(rename_all)]` acima).
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertKind::TcpPortScan => "tcp_port_scan",
            AlertKind::UdpPortScan => "udp_port_scan",
            AlertKind::StealthScan => "stealth_scan",
            AlertKind::BruteForce => "brute_force",
        }
    }

    /// Rótulo legível exibido na UI e nos logs.
    pub fn label(&self) -> &'static str {
        match self {
            AlertKind::TcpPortScan => "PORT SCAN TCP",
            AlertKind::UdpPortScan => "PORT SCAN UDP",
            AlertKind::StealthScan => "SCAN FURTIVO",
            AlertKind::BruteForce => "BRUTE FORCE",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "tcp_port_scan" => Some(AlertKind::TcpPortScan),
            "udp_port_scan" => Some(AlertKind::UdpPortScan),
            "stealth_scan" => Some(AlertKind::StealthScan),
            "brute_force" => Some(AlertKind::BruteForce),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub timestamp: String,
    pub kind: AlertKind,
    pub kind_label: &'static str,
    pub src_ip: String,
    pub detail: String,
}

impl Alert {
    pub fn new(kind: AlertKind, src_ip: IpAddr, detail: String) -> Self {
        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        Alert {
            timestamp,
            kind,
            kind_label: kind.label(),
            src_ip: src_ip.to_string(),
            detail,
        }
    }
}
