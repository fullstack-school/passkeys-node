const $ = (id) => document.getElementById(id);

async function post(path, body = {}) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

// #region browser
export async function addPasskey() {
  const json = await post('/passkeys/register/options');
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(json),
  });
  await post('/passkeys/register/verify', credential.toJSON());
}

export async function signInWithPasskey() {
  const json = await post('/passkeys/login/options');
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json),
  });
  await post('/passkeys/login/verify', credential.toJSON());
}
// #endregion browser

async function refresh() {
  const res = await fetch('/me');
  const { email } = await res.json();
  $('who').textContent = res.ok ? `Signed in as ${email}` : 'Not signed in';
}

const run = (action) => async (event) => {
  event.preventDefault();
  try {
    await action(event);
    await refresh();
  } catch (error) {
    $('who').textContent = error.message;
  }
};

$('account').addEventListener(
  'submit',
  run((event) =>
    post(
      event.submitter.value,
      Object.fromEntries(new FormData(event.target)),
    ),
  ),
);
$('add').addEventListener('click', run(addPasskey));
$('passkey').addEventListener('click', run(signInWithPasskey));
$('logout').addEventListener('click', run(() => post('/logout')));
refresh();
