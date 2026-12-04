// SPDX-License-Identifier: AGPL-3.0-only

const SLOW_STEP_MS = 250;

type RelayStep =
  | "cloud_verify"
  | "cloud_quota"
  | "storage_direct_put"
  | "storage_upload_head"
  | "storage_snapshot_copy"
  | "storage_snapshot_head";

export async function timeRelayStep<T>(step: RelayStep, operation: () => Promise<T>): Promise<T> {
  const start = performance.now();
  try {
    return await operation();
  } finally {
    const duration = performance.now() - start;
    if (duration >= SLOW_STEP_MS) {
      console.info({ relay_step: step, duration_ms: Math.round(duration) });
    }
  }
}
