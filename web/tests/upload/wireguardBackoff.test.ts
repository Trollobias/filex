import { describe, expect, it } from 'vitest';
import {
  computeRetryDelayMs,
  partitionSmallFileBatches,
  runBoundedPool,
} from '../../../packages/core/src/lib/uploadBatcher';

function makeFile(name: string, size: number): File {
  return new File([new Uint8Array(size)], name, { type: 'application/octet-stream' });
}

describe('WireGuard upload batcher & backoff', () => {
  it('computes exponential jittered backoff capped at maxMs', () => {
    expect(computeRetryDelayMs(0, 500, 30000, () => 0)).toBe(250);
    expect(computeRetryDelayMs(0, 500, 30000, () => 1)).toBe(500);
    expect(computeRetryDelayMs(1, 500, 30000, () => 1)).toBe(1000);
    expect(computeRetryDelayMs(3, 500, 30000, () => 1)).toBe(4000);
    expect(computeRetryDelayMs(10, 500, 30000, () => 1)).toBe(30000);
    expect(computeRetryDelayMs(10, 500, 30000, () => 0)).toBe(15000);
  });

  it('partitions small files by count and total byte caps', () => {
    const many = Array.from({ length: 60 }, (_, i) => makeFile(`f${i}.txt`, 10));
    const byCount = partitionSmallFileBatches(many, 25, 8 * 1024 * 1024);
    expect(byCount.map((b) => b.length)).toEqual([25, 25, 10]);

    const heavy = [
      makeFile('a.bin', 5 * 1024 * 1024),
      makeFile('b.bin', 5 * 1024 * 1024),
      makeFile('c.bin', 2 * 1024 * 1024),
    ];
    const byBytes = partitionSmallFileBatches(heavy, 25, 8 * 1024 * 1024);
    expect(byBytes.map((b) => b.map((f) => f.name))).toEqual([['a.bin'], ['b.bin', 'c.bin']]);
    expect(partitionSmallFileBatches([])).toEqual([]);
  });

  it('enforces strict concurrency ceiling in runBoundedPool', async () => {
    let active = 0;
    let maxActive = 0;
    const tasks = Array.from({ length: 10 }, (_, i) => async () => {
      active++;
      maxActive = Math.max(maxActive, active);
      await new Promise((res) => setTimeout(res, 10));
      active--;
      return i * 2;
    });

    const out = await runBoundedPool(tasks, 3);
    expect(maxActive).toBeLessThanOrEqual(3);
    expect(out).toEqual([0, 2, 4, 6, 8, 10, 12, 14, 16, 18]);
  });
});
