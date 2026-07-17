/** Returns monotonic time in milliseconds. */
export interface Clock {
  now(): number;
}

export class SystemClock implements Clock {
  now(): number {
    return performance.now();
  }
}

export class ManualClock implements Clock {
  #now: number;

  constructor(initialMilliseconds = 0) {
    assertDuration(initialMilliseconds, "initialMilliseconds");
    this.#now = initialMilliseconds;
  }

  now(): number {
    return this.#now;
  }

  advance(milliseconds: number): void {
    assertDuration(milliseconds, "milliseconds");
    this.#now += milliseconds;
  }
}

function assertDuration(value: number, name: string): void {
  if (!Number.isFinite(value) || value < 0) {
    throw new RangeError(`${name} must be a finite non-negative number`);
  }
}
