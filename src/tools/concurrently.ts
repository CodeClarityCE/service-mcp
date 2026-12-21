/**
 * Reads each item with at most a few reads at once, and keeps the results in the items' order
 * @throws {Error} The first error a read throws; no read starts after it
 *
 * @param items What to read, such as the workspaces of an analysis
 * @param concurrency How many reads may run at once
 * @param read Reads one item
 * @returns the result of each item, in the items' order
 */
export async function mapConcurrently<Item, Result>(
  items: Item[],
  concurrency: number,
  read: (item: Item) => Promise<Result>,
): Promise<Result[]> {
  const results: Result[] = [];
  let next = 0;
  let failed = false;
  const reader = async (): Promise<void> => {
    while (!failed && next < items.length) {
      const index = next++;
      try {
        results[index] = await read(items[index] as Item);
      } catch (error) {
        failed = true;
        throw error;
      }
    }
  };
  const readers = Array.from(
    { length: Math.min(concurrency, items.length) },
    reader,
  );
  await Promise.all(readers);
  return results;
}
