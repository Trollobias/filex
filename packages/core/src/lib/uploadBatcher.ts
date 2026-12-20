/**
 * Helpers for WireGuard-resilient chunked/small-file uploads (ADR-004).
 */

export const DEFAULT_SMALL_BATCH_MAX_FILES = 25;
export const DEFAULT_SMALL_BATCH_MAX_BYTES = 8 * 1024 * 1024;
export const DEFAULT_UPLOAD_CONCURRENCY = 3;

/**
 * Computes exponential backoff with multiplicative jitter in [0.5, 1.0].
 * Attempt is 0-indexed (attempt 0 => first retry).
 */
export function computeRetryDelayMs(
  attempt: number,
  baseMs = 500,
  maxMs = 30000,
  rand: () => number = Math.random,
): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  const exp = Math.min(maxMs, baseMs * Math.pow(2, safeAttempt));
  const jitter = 0.5 + 0.5 * Math.min(1, Math.max(0, rand()));
  return Math.round(exp * jitter);
}

/**
 * Partitions small files into micro-batches bounded by file count and total
 * byte size so uploads of many small files amortize HTTP/SMB round-trips
 * without creating giant monolithic requests.
 */
export function partitionSmallFileBatches(
  files: File[],
  maxFiles = DEFAULT_SMALL_BATCH_MAX_FILES,
  maxBytes = DEFAULT_SMALL_BATCH_MAX_BYTES,
): File[][] {
  if (files.length === 0) return [];
  const capFiles = Math.max(1, Math.floor(maxFiles));
  const capBytes = Math.max(1, Math.floor(maxBytes));
  const batches: File[][] = [];
  let current: File[] = [];
  let currentBytes = 0;

  for (const file of files) {
    const size = Math.max(0, file.size || 0);
    if (
      current.length > 0 &&
      (current.length >= capFiles || currentBytes + size > capBytes)
    ) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(file);
    currentBytes += size;
  }
  if (current.length > 0) batches.push(current);
  return batches;
}

/**
 * Runs async task factories with a strict concurrency ceiling while preserving
 * result order. Rejects with the first error once settled tasks finish or
 * bubbles immediately per Promise semantics.
 */
export async function runBoundedPool<T>(
  tasks: Array<() => Promise<T>>,
  concurrency = DEFAULT_UPLOAD_CONCURRENCY,
): Promise<T[]> {
  if (tasks.length === 0) return [];
  const limit = Math.max(1, Math.min(Math.floor(concurrency), tasks.length));
  const results = new Array<T>(tasks.length);
  let nextIdx = 0;
  let failed = false;
  let firstErr: unknown;

  async function worker() {
    while (!failed) {
      const idx = nextIdx++;
      if (idx >= tasks.length) return;
      try {
        results[idx] = await tasks[idx]();
      } catch (err) {
        if (!failed) {
          failed = true;
          firstErr = err;
        }
        return;
      }
    }
  }

  await Promise.all(Array.from({ length: limit }, () => worker()));
  if (failed) throw firstErr;
  return results;
}
