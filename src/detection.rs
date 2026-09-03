//! Lógica de detecção: recebe pacotes já capturados, atualiza o estado por
//! IP e dispara alertas via `AlertHub` quando um threshold é ultrapassado.

use crate::alerts::AlertKind;
use crate::config::Config;
use crate::flood::{self, FloodMap};
use crate::hub::AlertHub;
use crate::state::{IpState, StateMap};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::{TcpFlags, TcpPacket};
use pnet::packet::udp::UdpPacket;
use pnet::packet::Packet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

pub fn handle_ethernet(
    eth: &EthernetPacket,
    state: &StateMap,
    flood_state: &FloodMap,
    config: &Config,
    hub: &Arc<AlertHub>,
) {
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        return; // MVP: só IPv4
    }

    let Some(ipv4) = Ipv4Packet::new(eth.payload()) else { return };
    let src_ip = IpAddr::V4(ipv4.get_source());

    if config.allowlist.contains(&src_ip) {
        return;
    }

    match ipv4.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => handle_tcp(&ipv4, src_ip, state, flood_state, config, hub),
        IpNextHeaderProtocols::Udp => handle_udp(&ipv4, src_ip, state, flood_state, config, hub),
        _ => {}
    }
}

fn handle_tcp(
    ipv4: &Ipv4Packet,
    src_ip: IpAddr,
    state: &StateMap,
    flood_state: &FloodMap,
    config: &Config,
    hub: &Arc<AlertHub>,
) {
    let Some(tcp) = TcpPacket::new(ipv4.payload()) else { return };

    let dst_port = tcp.get_destination();
    let flags = tcp.get_flags();

    let is_syn_only = flags & TcpFlags::SYN != 0 && flags & TcpFlags::ACK == 0;
    let is_stealth = is_stealth_scan_flags(flags);

    if !is_syn_only && !is_stealth {
        return;
    }

    let now = Instant::now();

    // Detecção volumétrica (SYN flood / HTTP flood / DDoS) — agrupada por
    // porta de destino, independente da detecção de scan abaixo.
    if is_syn_only {
        flood::record_tcp_syn(flood_state, dst_port, src_ip, now, config, hub);
    }

    let mut entry = state.entry(src_ip).or_insert_with(IpState::default);
    entry.tcp_events.push((dst_port, now, flags));
    entry.prune(now, config.window);

    if is_stealth {
        hub.raise(
            AlertKind::StealthScan,
            src_ip,
            format!("flags incomuns ({:#04x}) -> porta {dst_port}", flags),
        );
    }

    let distinct_ports = entry.distinct_tcp_ports();
    if distinct_ports >= config.tcp_port_scan_threshold {
        hub.raise(
            AlertKind::TcpPortScan,
            src_ip,
            format!("{distinct_ports} portas TCP distintas em {:?}", config.window),
        );
        entry.tcp_events.clear();
    }

    if config.sensitive_ports.contains(&dst_port) {
        let hits = entry.tcp_hits_on_port(dst_port);
        if hits >= config.brute_force_threshold {
            hub.raise(
                AlertKind::BruteForce,
                src_ip,
                format!("{hits} tentativas na porta {dst_port} em {:?}", config.window),
            );
            entry.tcp_events.retain(|(p, _, _)| *p != dst_port);
        }
    }
}

fn handle_udp(
    ipv4: &Ipv4Packet,
    src_ip: IpAddr,
    state: &StateMap,
    flood_state: &FloodMap,
    config: &Config,
    hub: &Arc<AlertHub>,
) {
    let Some(udp) = UdpPacket::new(ipv4.payload()) else { return };
    let dst_port = udp.get_destination();

    let now = Instant::now();

    // Detecção volumétrica (UDP flood / DDoS), independente da contagem de
    // portas distintas usada para UDP port scan logo abaixo.
    flood::record_udp(flood_state, dst_port, src_ip, now, config, hub);

    let mut entry = state.entry(src_ip).or_insert_with(IpState::default);
    entry.udp_events.push((dst_port, now));
    entry.prune(now, config.window);

    let distinct_ports = entry.distinct_udp_ports();
    if distinct_ports >= config.udp_port_scan_threshold {
        hub.raise(
            AlertKind::UdpPortScan,
            src_ip,
            format!("{distinct_ports} portas UDP distintas em {:?}", config.window),
        );
        entry.udp_events.clear();
    }
}

/// Flags TCP incomuns usadas por nmap para scans furtivos:
/// NULL scan (nenhuma flag), FIN scan (só FIN), XMAS scan (FIN+PSH+URG)
fn is_stealth_scan_flags(flags: u8) -> bool {
    let null_scan = flags == 0;
    let fin_scan = flags == TcpFlags::FIN;
    let xmas_scan = flags == (TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG);
    null_scan || fin_scan || xmas_scan
}
