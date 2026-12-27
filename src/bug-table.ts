import type { Browser } from 'playwright-core';
import { type Kind, launch } from './authenticator.ts';
import { BUGS, plant } from './bugs.ts';
import { CHECKS } from './checks.ts';
import { type Passkeys, startServer } from './server.ts';

/** Runs every check with one kind of passkey; returns the ones that failed. */
export async function failures(
  browser: Browser,
  kind: Kind,
  routes?: Passkeys,
) {
  const failed: Record<string, string> = {};
  const server = await startServer(routes);
  try {
    for (const [name, check] of Object.entries(CHECKS)) {
      // Playwright's authenticator always says it verified the user.
      if (kind === 'playwright' && name.includes('or PIN')) continue;
      await check({ browser, origin: server.origin, kind }).catch(
        (error: Error) => {
          failed[name] = error.message.split('\n')[0] ?? '';
        },
      );
    }
  } finally {
    await server.close();
  }
  return failed;
}

export const KINDS = ['counting', 'synced', 'playwright'] as const;

/** Runs jobs a few at a time; each has its own server and profiles. */
export async function pool<T>(jobs: (() => Promise<T>)[], workers = 4) {
  const results: T[] = [];
  const queue = jobs.entries();
  await Promise.all(
    Array.from({ length: workers }, async () => {
      for (const [i, job] of queue) results[i] = await job();
    }),
  );
  return results;
}

if (import.meta.main) {
  const browser = await launch();
  const bugs = Object.keys(BUGS);
  const rows = [undefined, ...bugs];
  const workers = Number(process.env.WORKERS ?? 4);
  const cells = await pool(
    rows.flatMap((name) =>
      KINDS.map((kind) => async () => {
        const routes = name ? await plant(name) : undefined;
        return Object.entries(await failures(browser, kind, routes));
      }),
    ),
    workers,
  );
  await browser.close();
  console.log(`${'planted bug'.padEnd(40)}counting  synced  playwright`);
  const caught = [0, 0, 0];
  for (const [r, name] of rows.entries()) {
    const row = KINDS.map((_, k) => cells[r * KINDS.length + k] ?? []);
    const [a, b, c] = row.map((f) => (f.length ? 'red' : 'green'));
    console.log(
      `${(name ?? 'none').padEnd(40)}${a?.padEnd(10)}${b?.padEnd(8)}${c}`,
    );
    for (const [k, failed] of row.entries()) {
      if (name && failed.length) caught[k] = (caught[k] ?? 0) + 1;
      if (process.argv.includes('--why'))
        for (const [check, why] of failed)
          console.log(`  ${KINDS[k]}: ${check}: ${why.slice(0, 110)}`);
    }
  }
  const [a, b, c] = caught.map((n) => `${n}/${bugs.length}`);
  console.log(`${'caught'.padEnd(40)}${a?.padEnd(10)}${b?.padEnd(8)}${c}`);
}
