// Vex CA admin page. Talks only to /admin/api on this same site.
const $ = (s) => document.querySelector(s);
const api = async (p, data) => {
  const r = await fetch('/admin/api/' + p, data === undefined ? { cache: 'no-store' } : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vex-Admin': '1' }, body: JSON.stringify(data) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'Request failed (' + r.status + ').');
  return j;
};
const msg = (el, text, kind) => { el.textContent = text; el.className = 'msg' + (kind ? ' ' + kind : ''); };
let NETS = {};

function showNow(ca) {
  const box = $('#nowVal');
  box.textContent = '';
  const dot = document.createElement('span');
  dot.className = 'dot' + (ca ? ' ok' : '');
  const t = document.createElement('span');
  t.textContent = ca ? `${ca.address}  ·  ${NETS[ca.chainId] || ca.chainId}` : 'coming soon';
  box.append(dot, t);
  if (ca) { const u = document.createElement('span'); u.className = 'nk'; u.style.margin = '0'; u.textContent = 'updated ' + new Date(ca.updated).toLocaleString(); box.append(u); }
}

function validate() {
  const a = $('#addr').value.trim();
  const ok = /^0x[0-9a-fA-F]{40}$/.test(a);
  $('#check').hidden = !ok;
  if (ok) {
    const g = $('#groups'); g.textContent = '';
    for (let i = 0; i < a.length; i += 4) { const s = document.createElement('span'); s.textContent = a.slice(i, i + 4); g.append(s); }
  }
  $('#save').disabled = !(ok && $('#confirm').value.trim().toLowerCase() === a.slice(-4).toLowerCase());
  if (a && !ok) msg($('#caMsg'), 'Needs 0x followed by 40 hex characters (' + Math.max(0, a.length - 2) + ' so far).', 'bad');
  else msg($('#caMsg'), '');
}

async function load() {
  const s = await api('state');
  NETS = s.networks;
  $('#login').hidden = s.authed;
  $('#panel').hidden = !s.authed;
  $('#logout').hidden = !s.authed;
  if (!s.authed) { $('#pw').focus(); return; }
  const sel = $('#net');
  if (!sel.options.length) for (const [id, name] of Object.entries(NETS).sort((a, b) => (a[0] === '4663' ? -1 : b[0] === '4663' ? 1 : 0))) sel.add(new Option(name, id));
  showNow(s.ca);
}

$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  msg($('#loginMsg'), 'Checking…');
  try { await api('login', { password: $('#pw').value }); $('#pw').value = ''; msg($('#loginMsg'), ''); await load(); $('#addr').focus(); }
  catch (err) { msg($('#loginMsg'), err.message, 'bad'); }
});
$('#logout').addEventListener('click', async () => { await api('logout', {}).catch(() => {}); load(); });
$('#addr').addEventListener('input', validate);
$('#confirm').addEventListener('input', validate);
$('#caForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#save').disabled = true;
  msg($('#caMsg'), 'Publishing…');
  try {
    const r = await api('ca', { address: $('#addr').value.trim(), chainId: Number($('#net').value) });
    showNow(r.ca);
    $('#addr').value = ''; $('#confirm').value = ''; validate();
    msg($('#caMsg'), 'Published. The home page shows it now.', 'good');
  } catch (err) { msg($('#caMsg'), err.message, 'bad'); validate(); }
});
$('#clear').addEventListener('click', async () => {
  if ($('#clear').dataset.sure !== '1') { $('#clear').dataset.sure = '1'; $('#clear').textContent = 'Click again to remove the CA'; setTimeout(() => { $('#clear').dataset.sure = ''; $('#clear').textContent = 'Back to "coming soon"'; }, 3000); return; }
  $('#clear').dataset.sure = '';
  $('#clear').textContent = 'Back to "coming soon"';
  try { await api('ca', { clear: true }); showNow(null); msg($('#caMsg'), 'Removed. The home page says "coming soon" again.', 'good'); }
  catch (err) { msg($('#caMsg'), err.message, 'bad'); }
});
load().catch((e) => msg($('#loginMsg'), e.message, 'bad'));
