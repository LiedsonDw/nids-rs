//! Dashboard web embutido (tiny_http, sem async runtime). Serve uma página
//! HTML estática (com JS vanilla que faz polling) e dois endpoints JSON
//! lidos diretamente do banco SQLite via `AlertHub`.

use crate::hub::AlertHub;
use std::sync::Arc;

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="UTF-8">
<title>nids-rs — Dashboard</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    background: #0f1420; color: #e6e9ef; margin: 0; padding: 24px;
  }
  h1 { font-size: 1.4rem; margin: 0 0 4px; }
  .sub { color: #8a92a6; margin-bottom: 20px; font-size: 0.85rem; }
  .cards { display: flex; gap: 12px; margin-bottom: 24px; flex-wrap: wrap; }
  .card {
    background: #161c2c; border: 1px solid #232a3d; border-radius: 10px;
    padding: 14px 18px; min-width: 140px;
  }
  .card .n { font-size: 1.8rem; font-weight: 700; }
  .card .l { font-size: 0.75rem; color: #8a92a6; text-transform: uppercase; letter-spacing: 0.04em; }
  table { width: 100%; border-collapse: collapse; background: #161c2c; border-radius: 10px; overflow: hidden; }
  th, td { padding: 10px 14px; text-align: left; font-size: 0.85rem; }
  th { background: #1e2536; color: #8a92a6; font-weight: 600; text-transform: uppercase; font-size: 0.7rem; letter-spacing: 0.05em; }
  tr:not(:last-child) td { border-bottom: 1px solid #232a3d; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 600; }
  .tcp_port_scan { background: #2c2410; color: #f0b429; }
  .udp_port_scan { background: #12283a; color: #4fb0e6; }
  .stealth_scan  { background: #2e1830; color: #d15fd6; }
  .brute_force   { background: #331414; color: #f4655a; }
  .empty { color: #8a92a6; padding: 20px; text-align: center; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; background:#3ddc84; margin-right:6px; animation: pulse 1.5s infinite; }
  @keyframes pulse { 0%,100%{opacity:1;} 50%{opacity:.3;} }

  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .chart { background: #161c2c; border: 1px solid #232a3d; border-radius: 10px; padding: 14px 18px; }
  .chart.wide { grid-column: 1 / -1; }
  .chart h2 { font-size: 0.72rem; color: #8a92a6; text-transform: uppercase; letter-spacing: 0.05em; margin: 0 0 12px; font-weight: 600; }
  .chart svg { width: 100%; height: auto; display: block; }
  .legend { display: flex; flex-wrap: wrap; gap: 6px 14px; font-size: 0.78rem; color: #8a92a6; margin-top: 10px; }
  .legend i { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 6px; }
  .donut-wrap { display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }
  .donut-wrap svg { width: 160px; flex: none; }
  .ip-row { display: grid; grid-template-columns: 130px 1fr 36px; gap: 10px; align-items: center; font-size: 0.8rem; margin-bottom: 8px; }
  .ip-bar { background: #1e2536; border-radius: 4px; height: 10px; overflow: hidden; }
  .ip-bar div { height: 100%; background: #4fb0e6; border-radius: 4px; transition: width .4s; }
  .ip-n { text-align: right; color: #8a92a6; }
</style>
</head>
<body>
  <h1><span class="dot"></span>nids-rs — Alertas</h1>
  <div class="sub">Dados persistidos em SQLite · atualiza a cada 2s · <span id="last-update">—</span></div>

  <div class="cards" id="cards"></div>

  <div class="charts">
    <div class="chart wide">
      <h2>Alertas por minuto (últimos 30 min)</h2>
      <div id="chart-timeline"></div>
    </div>
    <div class="chart">
      <h2>Distribuição por tipo</h2>
      <div id="chart-donut" class="donut-wrap"></div>
    </div>
    <div class="chart">
      <h2>Top origens (últimos 200 alertas)</h2>
      <div id="chart-ips"></div>
    </div>
  </div>

  <table>
    <thead>
      <tr><th>Hora</th><th>Tipo</th><th>Origem</th><th>Detalhe</th></tr>
    </thead>
    <tbody id="rows"><tr><td colspan="4" class="empty">Aguardando alertas...</td></tr></tbody>
  </table>

<script>
const KINDS = ['tcp_port_scan', 'udp_port_scan', 'stealth_scan', 'brute_force'];
const COLORS = { tcp_port_scan: '#f0b429', udp_port_scan: '#4fb0e6', stealth_scan: '#d15fd6', brute_force: '#f4655a' };
const LABELS = { tcp_port_scan: 'Port Scan TCP', udp_port_scan: 'Port Scan UDP', stealth_scan: 'Scan Furtivo', brute_force: 'Brute Force' };
const MINUTES = 30;

const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

function parseTs(t) {
  if (typeof t === 'number') return new Date(t < 1e12 ? t * 1000 : t);
  let d = new Date(t);
  if (isNaN(d)) d = new Date(String(t).replace(' ', 'T'));
  return isNaN(d) ? null : d;
}

function legend() {
  return '<div class="legend">' + KINDS.map(k =>
    `<span><i style="background:${COLORS[k]}"></i>${LABELS[k]}</span>`).join('') + '</div>';
}

function drawTimeline(alerts) {
  const el = document.getElementById('chart-timeline');
  const now = Date.now();
  const buckets = Array.from({ length: MINUTES }, () => ({}));
  let parsedAny = false;

  for (const a of alerts) {
    const d = parseTs(a.timestamp);
    if (!d) continue;
    parsedAny = true;
    const idx = MINUTES - 1 - Math.floor((now - d.getTime()) / 60000);
    if (idx < 0 || idx >= MINUTES) continue;
    buckets[idx][a.kind] = (buckets[idx][a.kind] || 0) + 1;
  }
  if (alerts.length && !parsedAny) {
    el.innerHTML = '<div class="empty">Formato de timestamp não reconhecido.</div>';
    return;
  }

  const totals = buckets.map(b => Object.values(b).reduce((s, v) => s + v, 0));
  const max = Math.max(1, ...totals);
  const W = 900, H = 200, L = 32, B = 22, T = 8;
  const plotW = W - L, plotH = H - B - T;
  const bw = plotW / MINUTES;

  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">`;
  // grade horizontal
  for (let i = 0; i <= 2; i++) {
    const y = T + plotH - (plotH * i) / 2;
    svg += `<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" stroke="#232a3d"/>`;
    svg += `<text x="${L - 6}" y="${y + 4}" text-anchor="end" font-size="11" fill="#8a92a6">${Math.round((max * i) / 2)}</text>`;
  }
  // barras empilhadas
  buckets.forEach((b, i) => {
    let yCursor = T + plotH;
    for (const k of KINDS) {
      const v = b[k] || 0;
      if (!v) continue;
      const h = (v / max) * plotH;
      yCursor -= h;
      svg += `<rect x="${L + i * bw + 1}" y="${yCursor}" width="${bw - 2}" height="${h}" rx="2" fill="${COLORS[k]}"><title>${LABELS[k]}: ${v}</title></rect>`;
    }
  });
  // eixo X
  svg += `<text x="${L}" y="${H - 6}" font-size="11" fill="#8a92a6">-${MINUTES}m</text>`;
  svg += `<text x="${L + plotW / 2}" y="${H - 6}" text-anchor="middle" font-size="11" fill="#8a92a6">-${MINUTES / 2}m</text>`;
  svg += `<text x="${W}" y="${H - 6}" text-anchor="end" font-size="11" fill="#8a92a6">agora</text>`;
  svg += '</svg>';

  el.innerHTML = svg + legend();
}

function drawDonut(counts) {
  const el = document.getElementById('chart-donut');
  const total = KINDS.reduce((s, k) => s + (counts[k] || 0), 0);
  const r = 50, C = 2 * Math.PI * r;

  let svg = '<svg viewBox="0 0 140 140"><g transform="rotate(-90 70 70)">';
  svg += `<circle cx="70" cy="70" r="${r}" fill="none" stroke="#1e2536" stroke-width="20"/>`;
  let offset = 0;
  if (total > 0) {
    for (const k of KINDS) {
      const v = counts[k] || 0;
      if (!v) continue;
      const len = (v / total) * C;
      svg += `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${COLORS[k]}" stroke-width="20"
                stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-offset}"><title>${LABELS[k]}: ${v}</title></circle>`;
      offset += len;
    }
  }
  svg += '</g>';
  svg += `<text x="70" y="75" text-anchor="middle" font-size="22" font-weight="700" fill="#e6e9ef">${total}</text></svg>`;

  const items = KINDS.map(k => {
    const v = counts[k] || 0;
    const pct = total ? Math.round((v / total) * 100) : 0;
    return `<div><i style="display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:6px;background:${COLORS[k]}"></i>${LABELS[k]} — <b>${v}</b> (${pct}%)</div>`;
  }).join('');

  el.innerHTML = svg + `<div style="font-size:.8rem;line-height:1.9">${items}</div>`;
}

function drawTopIps(alerts) {
  const el = document.getElementById('chart-ips');
  const map = {};
  alerts.forEach(a => { map[a.src_ip] = (map[a.src_ip] || 0) + 1; });
  const top = Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, 5);
  if (!top.length) { el.innerHTML = '<div class="empty">Sem dados.</div>'; return; }
  const max = top[0][1];
  el.innerHTML = top.map(([ip, n]) => `
    <div class="ip-row">
      <span>${esc(ip)}</span>
      <div class="ip-bar"><div style="width:${(n / max) * 100}%"></div></div>
      <span class="ip-n">${n}</span>
    </div>`).join('');
}

async function refresh() {
  try {
    const [statsRes, alertsRes] = await Promise.all([
      fetch('/api/stats'),
      fetch('/api/alerts')
    ]);
    const stats = await statsRes.json();
    const alerts = await alertsRes.json();

    const c = stats.counts_by_kind || {};
    document.getElementById('cards').innerHTML = `
      <div class="card"><div class="n">${stats.total || 0}</div><div class="l">Total (histórico)</div></div>
      <div class="card"><div class="n">${c.tcp_port_scan || 0}</div><div class="l">Port Scan TCP</div></div>
      <div class="card"><div class="n">${c.udp_port_scan || 0}</div><div class="l">Port Scan UDP</div></div>
      <div class="card"><div class="n">${c.stealth_scan || 0}</div><div class="l">Scan Furtivo</div></div>
      <div class="card"><div class="n">${c.brute_force || 0}</div><div class="l">Brute Force</div></div>
    `;

    drawTimeline(alerts);
    drawDonut(c);
    drawTopIps(alerts);

    const rowsEl = document.getElementById('rows');
    if (alerts.length === 0) {
      rowsEl.innerHTML = '<tr><td colspan="4" class="empty">Aguardando alertas...</td></tr>';
    } else {
      rowsEl.innerHTML = alerts.map(a => `
        <tr>
          <td>${esc(a.timestamp)}</td>
          <td><span class="badge ${esc(a.kind)}">${esc(a.kind_label)}</span></td>
          <td>${esc(a.src_ip)}</td>
          <td>${esc(a.detail)}</td>
        </tr>
      `).join('');
    }

    document.getElementById('last-update').textContent = 'última atualização: ' + new Date().toLocaleTimeString();
  } catch (e) {
    document.getElementById('last-update').textContent = 'erro ao buscar dados: ' + e;
  }
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"##;

/// Nº de alertas recentes trazidos para a tabela do dashboard.
const RECENT_ALERTS_LIMIT: usize = 200;

pub fn run(hub: Arc<AlertHub>, port: u16) {
    let addr = format!("0.0.0.0:{port}");
    let server = match tiny_http::Server::http(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[aviso] não foi possível iniciar o dashboard web em {addr}: {e}");
            return;
        }
    };
    println!("[info] dashboard web disponível em http://localhost:{port}");

    for request in server.incoming_requests() {
        let response = match request.url() {
            "/" | "/index.html" => tiny_http::Response::from_string(INDEX_HTML).with_header(
                "Content-Type: text/html; charset=utf-8".parse::<tiny_http::Header>().unwrap(),
            ),
            "/api/alerts" => {
                let alerts = hub.recent(RECENT_ALERTS_LIMIT);
                let body = serde_json::to_string(&alerts).unwrap_or_else(|_| "[]".to_string());
                json_response(body)
            }
            "/api/stats" => {
                let counts = hub.counts_by_kind();
                let total = hub.total_count();
                let body = serde_json::json!({ "total": total, "counts_by_kind": counts }).to_string();
                json_response(body)
            }
            _ => tiny_http::Response::from_string("not found").with_status_code(404),
        };
        let _ = request.respond(response);
    }
}

fn json_response(body: String) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(body)
        .with_header("Content-Type: application/json".parse::<tiny_http::Header>().unwrap())
}