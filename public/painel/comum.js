const $ = id => document.getElementById(id);
const money = c => (Number(c || 0) / 100).toLocaleString('pt-BR', { style: 'currency', currency: 'BRL' });
const STATUS_LABEL = { pending: 'Novo', confirmed: 'Confirmado', preparing: 'Preparando', ready: 'Pronto', delivered: 'Entregue', cancelled: 'Cancelado' };
const PAY_LABEL = { dinheiro: 'Dinheiro', pix: 'Pix', cartao: 'Cartão', sem: 'Sem informar' };
const SOURCE_LABEL = { site: 'Site', balcao: 'Balcão', whatsapp: 'WhatsApp' };

// Chamada ao servidor. Sem corpo = GET; com corpo = POST. Se a sessão acabou, volta para a tela de entrada.
async function api(path, body) {
  const opt = body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
  const r = await fetch(path, opt);
  if (r.status === 401) { location.replace('/entrar/'); throw new Error('Sessão encerrada'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Falha na solicitação (' + r.status + ')');
  return d;
}
// Monta elementos sem innerHTML (nomes de clientes e produtos nunca viram código).
function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of kids.flat()) { if (c == null || c === false) continue; e.append(c.nodeType ? c : document.createTextNode(String(c))); }
  return e;
}
function say(el, text, err) { el.textContent = text; el.className = 'msg' + (err ? ' err' : ''); }
function maskPhone(v) { const d = v.replace(/\D/g, '').slice(0, 11); if (d.length > 7) return `(${d.slice(0, 2)}) ${d.slice(2, d.length > 10 ? 7 : 6)}-${d.slice(d.length > 10 ? 7 : 6)}`; if (d.length > 2) return `(${d.slice(0, 2)}) ${d.slice(2)}`; return d; }
function maskCep(v) { const d = v.replace(/\D/g, '').slice(0, 8); return d.length > 5 ? d.slice(0, 5) + '-' + d.slice(5) : d; }
function brTime(s) { const d = new Date(String(s).replace(' ', 'T') + 'Z'); return isNaN(d) ? '' : d.toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }); }
async function sair() { try { await fetch('/api/merchant/logout', { method: 'POST' }); } catch {} location.replace('/entrar/'); }
document.addEventListener('DOMContentLoaded', () => { const b = $('logout'); if (b) b.addEventListener('click', sair); });

// ===== Impressão de cupom (térmica) e aviso sonoro. As escolhas ficam guardadas só neste aparelho. =====
function mfGet(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch { return d; } }
function mfSet(k, v) { try { localStorage.setItem(k, v); return true; } catch { return false; } }
// Abre o cupom escondido e manda imprimir. idOrTest = número do pedido ou 'test'.
function printCupom(idOrTest) {
  const f = document.createElement('iframe');
  f.setAttribute('aria-hidden', 'true');
  f.style.cssText = 'position:fixed;right:0;bottom:0;width:1px;height:1px;border:0;opacity:0;pointer-events:none';
  f.src = '/painel/cupom.html?print=1&' + (idOrTest === 'test' ? 'test=1' : 'id=' + encodeURIComponent(idOrTest));
  document.body.append(f);
  setTimeout(() => f.remove(), 120000);
}
function beep() {
  try {
    const C = window.AudioContext || window.webkitAudioContext; const a = new C();
    const o = a.createOscillator(), g = a.createGain(); o.connect(g); g.connect(a.destination);
    o.frequency.value = 880; g.gain.value = 0.18; o.start();
    setTimeout(() => { o.frequency.value = 1175; }, 180);
    setTimeout(() => { o.stop(); a.close(); }, 420);
  } catch {}
}
