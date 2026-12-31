/** A local HTTP server that stands in for a notification webhook. */
import { createServer } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";

export interface WebhookRequest {
  readonly method: string | undefined;
  /** The path and query the request was made to. */
  readonly path: string | undefined;
  readonly headers: IncomingHttpHeaders;
  /** The body, as text. */
  readonly body: string;
  /** Whether the server has answered this request. */
  answered(): boolean;
  /** Answers the request. Nothing answers it otherwise, unless the server was told to. */
  answer(status: number, headers?: Record<string, string>): void;
}

export interface WebhookServer {
  /** Where the server listens: `http://127.0.0.1:<port>/hook`. */
  readonly url: string;
  readonly port: number;
  /** Every request received so far, whole, in order. */
  readonly requests: readonly WebhookRequest[];
  /** Closes the server and every connection to it, answered or not. */
  close(): Promise<void>;
}

/**
 * Starts a webhook on a free port of `127.0.0.1`. Each request is kept once
 * its body has been read, and then handed to `respond`; by default it is
 * answered `200` at once. A `respond` that does nothing leaves the request
 * open until the test answers it or the server is closed.
 */
export async function startWebhook(
  respond: (request: WebhookRequest) => void = (request) => {
    request.answer(200);
  },
): Promise<WebhookServer> {
  const requests: WebhookRequest[] = [];
  const server = createServer((incoming, response) => {
    const chunks: Buffer[] = [];
    incoming.on("data", (chunk: Buffer) => chunks.push(chunk));
    incoming.on("end", () => {
      const request: WebhookRequest = {
        method: incoming.method,
        path: incoming.url,
        headers: incoming.headers,
        body: Buffer.concat(chunks).toString("utf8"),
        answered: () => response.writableEnded,
        answer: (status, headers = {}) => {
          response.writeHead(status, headers);
          response.end();
        },
      };
      requests.push(request);
      respond(request);
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${String(port)}/hook`,
    port,
    requests,
    close: () =>
      new Promise((resolve) => {
        server.close(() => {
          resolve();
        });
        server.closeAllConnections();
      }),
  };
}

/** An address on `127.0.0.1` where nothing listens: a port that was just given back. */
export async function unusedWebhookUrl(): Promise<string> {
  const server = await startWebhook();
  await server.close();
  return server.url;
}
