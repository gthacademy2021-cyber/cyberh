const f = document.querySelector('#f'), msg = document.querySelector('#msg');
f.onsubmit = async e => {
  e.preventDefault();
  msg.textContent = '';
  try {
    const r = await fetch('/api/' + (e.submitter?.value || 'login'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(Object.fromEntries(new FormData(f))) });
    if (r.ok) location.href = '/'; else msg.textContent = (await r.json()).error;
  } catch { msg.textContent = 'Cannot reach the server. Try again.'; }
};
