import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { vi } from "vitest";
import { CodeClarityClient } from "../codeclarity";
import { createServer } from "./server";

/** One answer of the fake API with a status of its own, such as a 404 among 200s. */
export interface Answer {
  status: number;
  body: string;
}

/** A client connected to the server, and the URLs the server asked the fake API for. */
export interface Connection {
  client: Client;
  urls: string[];
}

/** Answers a URL, for reads that run at once and so ask in no fixed order. */
export type AnswerOf = (url: string) => string | Answer;

/**
 * Connects a client to the server, on a fake API that answers with status and body
 *
 * @param status The HTTP status of every answer that does not set its own
 * @param body The body of every answer, the answers in turn with the last one repeated, or the answer of each URL
 * @returns the connected client and the URLs the server asked for
 */
export async function connect(
  status: number,
  body: string | (string | Answer)[] | AnswerOf,
): Promise<Connection> {
  const bodies = typeof body === "string" ? [body] : body;
  const urls: string[] = [];
  // Restored after each test by vitest's unstubGlobals.
  vi.stubGlobal("fetch", (input: string | URL | Request): Promise<Response> => {
    const url = input instanceof Request ? input.url : input.toString();
    urls.push(url);
    const answer =
      typeof bodies === "function"
        ? bodies(url)
        : (bodies[Math.min(urls.length, bodies.length) - 1] ?? "");
    return Promise.resolve(
      typeof answer === "string"
        ? new Response(answer, { status })
        : new Response(answer.body, { status: answer.status }),
    );
  });
  const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
  const server = createServer(
    new CodeClarityClient("http://cc.test/api", "org-1", "ccot_test"),
    "test",
  );
  await server.connect(serverSide);
  const client = new Client({ name: "test", version: "test" });
  await client.connect(clientSide);
  return { client, urls };
}
