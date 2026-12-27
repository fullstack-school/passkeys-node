import { startAuthentication, startRegistration } from '/vendor/simplewebauthn/index.js';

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
  $('#passkey-add').hidden = !email;
  $('#status').textContent = '';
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

function onPasskeyClick(selector, action) {
  $(selector).addEventListener('click', async ({ target }) => {
    $('#error').textContent = '';
    $('#status').textContent = '';
    target.disabled = true;
    try {
      await action();
    } catch (error) {
      $('#error').textContent =
        error.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out' : error.message;
    } finally {
      target.disabled = false;
    }
  });
}

onPasskeyClick('#passkey-login', async () => {
  const email = $('#login [name=email]').value;
  const optionsJSON = await api('/passkeys/login/options', email ? { email } : {});
  show((await api('/passkeys/login/verify', await startAuthentication({ optionsJSON }))).email);
});

onPasskeyClick('#passkey-add', async () => {
  const optionsJSON = await api('/passkeys/register/options', {});
  await api('/passkeys/register/verify', await startRegistration({ optionsJSON }));
  $('#status').textContent = 'Passkey added';
});

$('#logout').addEventListener('click', async () => {
  await api('/logout', {});
  show(null);
});

api('/me').then(({ email }) => show(email), () => show(null));
