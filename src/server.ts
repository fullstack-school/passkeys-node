import type { AddressInfo } from 'node:net';
import { createApp } from './app.ts';
import { passkeys } from './passkeys.ts';

export type Passkeys = typeof passkeys;

/** Starts the app on a free port; the origin is known only once it listens. */
export async function startServer(routes: Passkeys = passkeys, port = 0) {
  const { createServer } = await import('node:http');
  const server = createServer();
  await new Promise<void>((ok) => server.listen(port, 'localhost', ok));
  const origin = `http://localhost:${(server.address() as AddressInfo).port}`;
  server.on('request', createApp(origin, routes));
  return {
    origin,
    close: () =>
      new Promise<void>((ok) => {
        server.close(() => ok());
        server.closeAllConnections();
      }),
  };
}

if (import.meta.main) {
  const { origin } = await startServer(
    passkeys,
    Number(process.env.PORT ?? 3000),
  );
  console.log(origin);
}
