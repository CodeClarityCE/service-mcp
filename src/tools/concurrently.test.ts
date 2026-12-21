import { describe, expect, it } from "vitest";
import { mapConcurrently } from "./concurrently";

/** A read the test ends when it chooses. */
interface PendingRead {
  item: number;
  finish: (value: string) => void;
  fail: (error: Error) => void;
}

/**
 * Lets a test run reads one step at a time
 *
 * @returns the read to pass, and the reads started and not yet ended
 */
function controlledReads(): {
  read: (item: number) => Promise<string>;
  pending: PendingRead[];
  started: number[];
} {
  const pending: PendingRead[] = [];
  const started: number[] = [];
  const read = (item: number): Promise<string> =>
    new Promise((resolve, reject) => {
      started.push(item);
      pending.push({ item, finish: resolve, fail: reject });
    });
  return { read, pending, started };
}

/**
 * Lets the reads that just ended start the next ones
 *
 * @returns once the waiting callbacks have run
 */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn++) {
    await Promise.resolve();
  }
}

describe("mapConcurrently", () => {
  it("runs at most the given number of reads at once, and keeps the items' order", async () => {
    const { read, pending, started } = controlledReads();

    const results = mapConcurrently([0, 1, 2, 3, 4], 2, read);
    expect(started).toEqual([0, 1]);

    // The second read ends first: the third starts, and the order holds.
    pending.splice(1, 1)[0]?.finish("one");
    await settle();
    expect(started).toEqual([0, 1, 2]);
    while (pending.length > 0) {
      const next = pending.shift();
      next?.finish(`read ${String(next.item)}`);
      await settle();
    }

    await expect(results).resolves.toEqual([
      "read 0",
      "one",
      "read 2",
      "read 3",
      "read 4",
    ]);
  });

  it("starts no read after one fails, and throws its error", async () => {
    const { read, pending, started } = controlledReads();

    const results = mapConcurrently([0, 1, 2, 3], 2, read);
    pending.shift()?.fail(new Error("HTTP 500"));
    await settle();
    pending.shift()?.finish("read 1");
    await settle();

    await expect(results).rejects.toThrow("HTTP 500");
    expect(started).toEqual([0, 1]);
  });

  it("reads nothing for no items", async () => {
    await expect(
      mapConcurrently([], 4, () => Promise.resolve("never")),
    ).resolves.toEqual([]);
  });
});
