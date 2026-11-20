import { describe, expect, it, vi } from "vitest";
import { RefreshRunner } from "./refresh-runner.ts";
import { RequestIndexRefresh } from "./request-index-refresh.ts";

function deferred<T>() {
  let resolve!: (value: T) => void;

  const promise = new Promise<T>((done) => {
    resolve = done;
  });

  return { promise, resolve };
}

function fixture() {
  const intent = new RequestIndexRefresh();
  const onError = vi.fn();
  let queue = ["old"];

  const runner = new RefreshRunner<{ queue: string[] | null }>({
    onValue: (snapshot) => {
      if (snapshot.queue !== null) {
        queue = snapshot.queue;
        intent.installed();
      }
    },
    onError,
    onBusy: () => {},
  });

  return { intent, runner, onError, queue: () => queue };
}

describe("request index refresh intent", () => {
  it("does not carry a cancelled tab load into the already installed view", () => {
    const intent = new RequestIndexRefresh();

    expect(intent.request(false, true)).toBe(true);
    expect(intent.request(false)).toBe(false);
  });

  it("keeps a full refresh pending when navigation supersedes it", async () => {
    const { intent, runner, onError, queue } = fixture();
    const pending = deferred<{ queue: string[] | null }>();
    const firstNeedsIndex = intent.request(true);
    const first = runner.run(() => pending.promise);

    await Promise.resolve();
    const navigationNeedsIndex = intent.request(false);

    await runner.run(async () => ({
      queue: navigationNeedsIndex ? ["new"] : null,
    }));
    pending.resolve({ queue: ["superseded"] });
    await first;
    expect(firstNeedsIndex).toBe(true);
    expect(navigationNeedsIndex).toBe(true);
    expect(queue()).toEqual(["new"]);
    expect(intent.request(false)).toBe(false);
    expect(onError).not.toHaveBeenCalled();
    runner.dispose();
  });

  it("retries a failed full refresh on the next poll without another user request", async () => {
    const { intent, runner, onError, queue } = fixture();
    intent.request(true);
    await runner.run(async () => {
      throw new Error("index unavailable");
    });
    const pollNeedsIndex = intent.request(false);

    expect(onError).toHaveBeenCalledOnce();
    expect(queue()).toEqual(["old"]);
    await runner.run(
      async () => ({ queue: pollNeedsIndex ? [] : null }),
      false,
    );
    expect(pollNeedsIndex).toBe(true);
    expect(queue()).toEqual([]);
    expect(intent.request(false)).toBe(false);
    runner.dispose();
  });

  it("retains intent until the entire index and page batch succeeds", async () => {
    const { intent, runner, onError } = fixture();
    intent.request(true);
    await runner.run(async () => {
      const index = ["fresh"];
      await Promise.reject(new Error("page unavailable"));

      return { queue: index };
    });

    expect(onError).toHaveBeenCalledOnce();
    expect(intent.request(false)).toBe(true);
    await runner.run(async () => ({ queue: ["fresh"] }));
    expect(intent.request(false)).toBe(false);
    runner.dispose();
  });

  it("does not lose intent when a busy runner skips a poll", async () => {
    const { intent, runner, queue } = fixture();
    const pending = deferred<{ queue: string[] | null }>();
    intent.request(true);
    const first = runner.run(() => pending.promise);
    const poll = vi.fn(async () => ({ queue: null }));

    expect(intent.request(false)).toBe(true);
    await runner.run(poll, false);
    expect(poll).not.toHaveBeenCalled();
    pending.resolve({ queue: ["fresh"] });
    await first;
    expect(queue()).toEqual(["fresh"]);
    expect(intent.request(false)).toBe(false);
    runner.dispose();
  });

  it("does not request an index after an ordinary page-only failure", async () => {
    const { intent, runner } = fixture();

    expect(intent.request(false)).toBe(false);
    await runner.run(async () => {
      throw new Error("page unavailable");
    });
    expect(intent.request(false)).toBe(false);
    runner.dispose();
  });
});
