document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    const target = tab.dataset.panel;
    document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t === tab));
    document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === target));
  });
});

document.querySelector('[data-action="save"]').addEventListener('click', async () => {
  const out = document.getElementById('resp-update');
  const username = document.getElementById('username').value.trim();
  const bio = document.getElementById('bio').value.trim();

  if (!username) { show(out, 'err', 'username required'); return }

  try {
    const res = await fetch('/api/profile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, bio })
    });
    const data = await res.json();
    show(out, res.ok ? 'ok' : 'err', JSON.stringify(data, null, 2));
  } catch (e) {
    show(out, 'err', e.message);
  }
});

document.querySelector('[data-action="fetch"]').addEventListener('click', async () => {
  const out = document.getElementById('resp-import');
  const url = document.getElementById('import-url').value.trim();

  if (!url) { show(out, 'err', 'url required'); return }

  try {
    const res = await fetch('/api/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const text = await res.text();
    show(out, res.ok ? 'ok' : 'err', text);
  } catch (e) {
    show(out, 'err', e.message);
  }
});

document.querySelectorAll('input, textarea').forEach(el => {
  el.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey && el.tagName !== 'TEXTAREA') {
      el.closest('.panel').querySelector('.btn').click();
    }
  });
});

function show(el, type, msg) {
  el.className = 'out ' + type;
  el.textContent = msg;
}
