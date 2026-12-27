const { browserSupportsWebAuthn, startAuthentication, startRegistration } = window.SimpleWebAuthnBrowser;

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
  $('#passkey-add').hidden = !email || !browserSupportsWebAuthn();
  $('#status').textContent = '';
  $('#error').textContent = '';
}

async function runPasskey(button, action) {
  button.disabled = true;
  $('#status').textContent = '';
  $('#error').textContent = '';
  try {
    await action();
  } catch (error) {
    $('#error').textContent =
      error.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out' : error.message;
  } finally {
    button.disabled = false;
  }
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

$('#passkey-login').hidden = !browserSupportsWebAuthn();
$('#passkey-login').addEventListener('click', (event) =>
  runPasskey(event.target, async () => {
    const email = $('#login [name=email]').value.trim();
    const optionsJSON = await api('/passkeys/login/options', email ? { email } : {});
    show((await api('/passkeys/login/verify', await startAuthentication({ optionsJSON }))).email);
  }),
);

$('#passkey-add').addEventListener('click', (event) =>
  runPasskey(event.target, async () => {
    const optionsJSON = await api('/passkeys/register/options', {});
    await api('/passkeys/register/verify', await startRegistration({ optionsJSON }));
    $('#status').textContent = 'Passkey added';
  }),
);

api('/me').then(({ email }) => show(email), () => show(null));
