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
  $('#error').textContent = '';
}

function passkeyError(error) {
  if (error.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out';
  if (error.name === 'InvalidStateError') return 'This device already has a passkey for your account';
  return error.message;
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

$('#passkey-login').addEventListener('click', async () => {
  const email = $('#login').elements.email.value.trim();
  $('#error').textContent = '';
  try {
    const optionsJSON = await api('/passkeys/login/options', email ? { email } : {});
    show((await api('/passkeys/login/verify', await startAuthentication({ optionsJSON }))).email);
  } catch (error) {
    $('#error').textContent = passkeyError(error);
  }
});

$('#passkey-add').addEventListener('click', async () => {
  $('#status').textContent = '';
  $('#error').textContent = '';
  try {
    const optionsJSON = await api('/passkeys/register/options', {});
    await api('/passkeys/register/verify', await startRegistration({ optionsJSON }));
    $('#status').textContent = 'Passkey added';
  } catch (error) {
    $('#error').textContent = passkeyError(error);
  }
});

$('#logout').addEventListener('click', async () => {
  await api('/logout', {});
  show(null);
});

api('/me').then(({ email }) => show(email), () => show(null));
