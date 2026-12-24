// SPDX-License-Identifier: AGPL-3.0-only

import { S3Error } from "./s3";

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
  let failure: string | undefined;
  let storageStatus: number | undefined;
  try {
    return await operation();
  } catch (error) {
    if (step.startsWith("storage_")) {
      storageStatus = error instanceof S3Error ? error.status : undefined;
      failure = error instanceof S3Error ? error.failure : "transport";
    }
    throw error;
  } finally {
    const duration = performance.now() - start;
    if (failure) {
      console.warn({ relay_step: step, duration_ms: Math.round(duration), failure, storage_status: storageStatus });
    } else if (duration >= SLOW_STEP_MS) {
      console.info({ relay_step: step, duration_ms: Math.round(duration) });
    }
  }
}
