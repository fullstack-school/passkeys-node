const $ = (selector) => document.querySelector(selector);

async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

function show(email) {
  $('#who').textContent = email ? `Signed in as ${email}` : 'Not signed in';
  $('#login').hidden = Boolean(email);
  $('#logout').hidden = !email;
}

$('#login').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { email, password } = Object.fromEntries(new FormData(event.target));
  $('#error').textContent = '';
  try {
    show((await api(`/${event.submitter.value}`, { email, password })).email);
  } catch (error) {
    $('#error').textContent = error.message;
  }
});

$('#logout').addEventListener('click', async () => {
  await api('/logout', {});
  show(null);
});

api('/me').then(({ email }) => show(email), () => show(null));
