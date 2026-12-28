/** A TCP relay in front of a server, for tests that need the server to go away. */
import type { AddressInfo, Socket } from "node:net";
import { connect, createServer } from "node:net";

export interface Relay {
  /** The port the relay listens on, on 127.0.0.1. */
  readonly port: number;
  /** Ends every connection through the relay and refuses new ones. Safe to call twice. */
  cut(): Promise<void>;
}

/** Listens on a free port of 127.0.0.1 and passes every connection on to `host:port`. */
export async function startRelay(host: string, port: number): Promise<Relay> {
  const sockets = new Set<Socket>();
  const server = createServer((client) => {
    const target = connect(port, host);
    for (const socket of [client, target]) {
      sockets.add(socket);
      socket.on("error", () => undefined);
      socket.on("close", () => sockets.delete(socket));
    }
    client.pipe(target);
    target.pipe(client);
    client.on("close", () => target.destroy());
    target.on("close", () => client.destroy());
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  let cut: Promise<void> | undefined;
  return {
    port: (server.address() as AddressInfo).port,
    cut: () => {
      cut ??= new Promise<void>((done) => {
        server.close(() => {
          done();
        });
        for (const socket of sockets) {
          socket.destroy();
        }
      });
      return cut;
    },
  };
}
