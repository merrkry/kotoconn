import { setTimeout as delay } from "node:timers/promises";

const MAX_TIMER_MS = 2_147_483_647;

export function durationMilliseconds(duration: Temporal.DurationLike): number {
  const parsed = Temporal.Duration.from(duration);
  if (parsed.years !== 0 || parsed.months !== 0 || parsed.weeks !== 0) {
    throw new RangeError("calendar units (years, months, weeks) are not supported");
  }
  if (parsed.sign < 0) {
    throw new RangeError("duration must not be negative");
  }
  const total = parsed.total("milliseconds");
  if (!Number.isFinite(total)) {
    throw new RangeError("duration out of range");
  }
  return total;
}

/** Waits for `milliseconds`, splitting waits that exceed Node's 32-bit timer limit. */
export async function sleep(milliseconds: number, signal: AbortSignal): Promise<void> {
  let remaining = milliseconds;
  while (remaining > MAX_TIMER_MS) {
    await delay(MAX_TIMER_MS, undefined, { signal });
    remaining -= MAX_TIMER_MS;
  }
  await delay(remaining, undefined, { signal });
}
