//! Estado em memória por IP de origem, usado só para a lógica de detecção
//! (janela deslizante de eventos). Isso é intencionalmente separado do
//! histórico persistido no banco: aqui é estado efêmero e de curta duração,
//! no banco é o registro definitivo dos alertas já confirmados.

use dashmap::DashMap;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct IpState {
    pub tcp_events: Vec<(u16, Instant, u8)>, // (porta, timestamp, flags)
    pub udp_events: Vec<(u16, Instant)>,     // (porta, timestamp)
}

impl IpState {
    pub fn prune(&mut self, now: Instant, window: Duration) {
        self.tcp_events.retain(|(_, ts, _)| now.duration_since(*ts) <= window);
        self.udp_events.retain(|(_, ts)| now.duration_since(*ts) <= window);
    }

    pub fn distinct_tcp_ports(&self) -> usize {
        self.tcp_events.iter().map(|(p, _, _)| *p).collect::<HashSet<_>>().len()
    }

    pub fn distinct_udp_ports(&self) -> usize {
        self.udp_events.iter().map(|(p, _)| *p).collect::<HashSet<_>>().len()
    }

    pub fn tcp_hits_on_port(&self, port: u16) -> usize {
        self.tcp_events.iter().filter(|(p, _, _)| *p == port).count()
    }

    pub fn is_empty(&self) -> bool {
        self.tcp_events.is_empty() && self.udp_events.is_empty()
    }
}

pub type StateMap = Arc<DashMap<IpAddr, IpState>>;

pub fn new_state_map() -> StateMap {
    Arc::new(DashMap::new())
}

/// Remove periodicamente IPs sem atividade recente, evitando crescimento
/// infinito de memória em capturas de longa duração.
pub fn spawn_cleanup_thread(state: StateMap, window: Duration, running: Arc<std::sync::atomic::AtomicBool>) {
    std::thread::spawn(move || {
        use std::sync::atomic::Ordering;
        while running.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(30));
            let now = Instant::now();
            state.retain(|_, s: &mut IpState| {
                s.prune(now, window);
                !s.is_empty()
            });
        }
    });
}
