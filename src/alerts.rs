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
    SynFlood,
    UdpFlood,
    HttpFlood,
    DdosSuspected,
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
            AlertKind::SynFlood => "syn_flood",
            AlertKind::UdpFlood => "udp_flood",
            AlertKind::HttpFlood => "http_flood",
            AlertKind::DdosSuspected => "ddos_suspected",
        }
    }

    /// Rótulo legível exibido na UI e nos logs.
    pub fn label(&self) -> &'static str {
        match self {
            AlertKind::TcpPortScan => "PORT SCAN TCP",
            AlertKind::UdpPortScan => "PORT SCAN UDP",
            AlertKind::StealthScan => "SCAN FURTIVO",
            AlertKind::BruteForce => "BRUTE FORCE",
            AlertKind::SynFlood => "SYN FLOOD",
            AlertKind::UdpFlood => "UDP FLOOD",
            AlertKind::HttpFlood => "HTTP/HTTPS FLOOD",
            AlertKind::DdosSuspected => "DDoS SUSPEITO",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "tcp_port_scan" => Some(AlertKind::TcpPortScan),
            "udp_port_scan" => Some(AlertKind::UdpPortScan),
            "stealth_scan" => Some(AlertKind::StealthScan),
            "brute_force" => Some(AlertKind::BruteForce),
            "syn_flood" => Some(AlertKind::SynFlood),
            "udp_flood" => Some(AlertKind::UdpFlood),
            "http_flood" => Some(AlertKind::HttpFlood),
            "ddos_suspected" => Some(AlertKind::DdosSuspected),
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
