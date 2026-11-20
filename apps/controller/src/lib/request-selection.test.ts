import { describe, expect, it } from "vitest";
import type { RequestIndexEntry } from "@traffic-policy/contracts/dashboard";
import { clearRequestsSchema } from "@traffic-policy/contracts/dashboard";
import {
  requestKey,
  reconcileRequestIndex,
  requestGroups,
  requestBatches,
  selectRequests,
  selectionState,
} from "./request-selection.ts";

const at = "2026-10-01T00:00:00.000Z";

const instance = "11111111-1111-4111-8111-111111111111";

const other = "22222222-2222-4222-8222-222222222222";

const queue: RequestIndexEntry[] = Array.from({ length: 1120 }, (_, index) => ({
  request: ["connection", String(index), at],
  instanceId: index % 4 === 0 ? instance : other,
  state: "needs-review",
}));

describe("request selection", () => {
  it("preserves surviving order and leaves arrivals and replacement identities unselected", () => {
    const closed = queue[0]!;
    const first = queue[1]!;
    const replaced = queue[2]!;
    const second = queue[3]!;

    const replacement: RequestIndexEntry = {
      ...replaced,
      request: ["connection", replaced.request[1], "2026-10-02T00:00:00.000Z"],
    };

    const arrival = queue[4]!;
    const previous = [closed, first, replaced, second];
    const selected = selectRequests(new Set(), previous, true);

    const latest = reconcileRequestIndex(previous, [
      arrival,
      second,
      replacement,
      first,
    ]);

    expect(latest).toEqual([first, second, arrival, replacement]);
    expect(selectionState(selected, latest)).toEqual({
      count: 2,
      checked: false,
      indeterminate: true,
    });
  });

  it("selects a page, an instance across pages, and the entire queue independently", () => {
    const groups = requestGroups(queue, "needs-review", {});
    const group = groups.find((entry) => entry.instanceId === instance)!;
    const page = group.pageEntries;
    const selectedPage = selectRequests(new Set(), page, true);
    expect(selectedPage.size).toBe(100);
    expect(selectionState(selectedPage, page)).toEqual({
      count: 100,
      checked: true,
      indeterminate: false,
    });
    expect(
      selectionState(
        selectedPage,
        requestGroups(queue, "needs-review", { [instance]: 1 })[0]!.pageEntries,
      ),
    ).toEqual({ count: 0, checked: false, indeterminate: false });
    const selectedInstance = selectRequests(selectedPage, group.entries, true);
    expect(selectedInstance.size).toBe(280);
    expect(selectionState(selectedInstance, group.entries)).toEqual({
      count: 280,
      checked: true,
      indeterminate: false,
    });
    expect(selectionState(selectedPage, group.entries)).toEqual({
      count: 100,
      checked: false,
      indeterminate: true,
    });
    expect(
      selectionState(
        selectedInstance,
        groups.find((entry) => entry.instanceId === other)!.entries,
      ),
    ).toEqual({ count: 0, checked: false, indeterminate: false });
    expect(selectRequests(selectedInstance, queue, true).size).toBe(1120);
    expect(selectRequests(selectedInstance, page, false).size).toBe(180);
  });

  it("paginates interleaved instances independently before slicing their pages", () => {
    const pages = { [instance]: 2, [other]: 1 };
    const groups = requestGroups(queue, "needs-review", pages);
    const first = groups.find((group) => group.instanceId === instance)!;
    const second = groups.find((group) => group.instanceId === other)!;

    expect(first.entries).toHaveLength(280);
    expect(first.page).toBe(2);
    expect(first.pageCount).toBe(3);
    expect(first.pageEntries).toEqual(
      queue.filter((entry) => entry.instanceId === instance).slice(200),
    );
    expect(second.page).toBe(1);
    expect(second.pageEntries).toEqual(
      queue.filter((entry) => entry.instanceId === other).slice(100, 200),
    );
    expect(
      requestGroups(queue, "needs-review", { ...pages, [instance]: 0 }).find(
        (group) => group.instanceId === other,
      ),
    ).toEqual(second);
    expect(
      requestGroups(queue.slice(0, 4), "needs-review", pages).every(
        (group) => group.page === 0,
      ),
    ).toBe(true);
  });

  it("retains every group and its count independently of expanded pages, including hosts", () => {
    const host: RequestIndexEntry = {
      request: ["host", "192.0.2.20", at],
      instanceId: null,
      state: "needs-review",
    };

    const groups = requestGroups([host, ...queue], "needs-review", {});
    const first = groups.find((group) => group.instanceId === instance)!;
    const selected = selectRequests(new Set(), first.entries, true);

    expect(groups.map((group) => [group.key, group.entries.length])).toEqual([
      ["hosts", 1],
      [instance, 280],
      [other, 840],
    ]);
    expect(selectionState(selected, first.entries).count).toBe(280);
    expect(
      requestGroups(
        [{ ...host, state: "dismissed" }, ...queue],
        "dismissed",
        {},
      ),
    ).toMatchObject([{ key: "hosts", entries: [{ state: "dismissed" }] }]);
    expect(requestGroups([], "needs-review", {})).toEqual([]);
  });

  it("keeps selection across pages without selecting new arrivals or recreated scopes", () => {
    const selected = selectRequests(new Set(), queue, true);

    const fresh: RequestIndexEntry = {
      ...queue[0]!,
      request: ["connection", "new", at],
    };

    const recreated: RequestIndexEntry = {
      ...queue[0]!,
      request: ["connection", "0", "2026-10-02T00:00:00.000Z"],
    };

    expect(selected.has(requestKey(fresh.request))).toBe(false);
    expect(selected.has(requestKey(recreated.request))).toBe(false);
    expect(selectionState(selected, [fresh, queue[10]!])).toEqual({
      count: 1,
      checked: false,
      indeterminate: true,
    });
    expect(
      requestGroups(queue, "needs-review", {
        [instance]: 1,
      })[0]!.pageEntries,
    ).toEqual(
      queue.filter((entry) => entry.instanceId === instance).slice(100, 200),
    );
  });

  it("loads only expanded group pages while keeping a collapsed inspector current", () => {
    const groups = requestGroups(queue, "needs-review", { [instance]: 1 });
    const first = groups.find((group) => group.instanceId === instance)!;
    const second = groups.find((group) => group.instanceId === other)!;
    const inspected = first.entries[0]!.request;

    expect(requestBatches(groups, new Set(), null)).toEqual([[]]);
    expect(requestBatches(groups, new Set([other]), null)).toEqual([
      second.pageEntries.map((entry) => entry.request),
    ]);
    expect(requestBatches(groups, new Set([other]), inspected)).toEqual([
      second.pageEntries.map((entry) => entry.request),
      [inspected],
    ]);
    expect(requestBatches(groups, new Set(), inspected)).toEqual([[inspected]]);
    expect(
      requestBatches(
        groups,
        new Set([instance]),
        first.pageEntries[0]!.request,
      ),
    ).toEqual([first.pageEntries.map((entry) => entry.request)]);
    const loaded = requestBatches(groups, new Set([instance, other]), null);
    expect(loaded.map((batch) => batch.length)).toEqual([100, 100]);
    expect(loaded[0]).toEqual(first.pageEntries.map((entry) => entry.request));
  });

  it("fits a full queue of compact references within the API's two MiB body limit", () => {
    const requests = [
      ...Array.from({ length: 5000 }, () => ["connection", "a".repeat(64), at]),
      ...Array.from({ length: 5000 }, () => ["dns", "b".repeat(64), at]),
      ...Array.from({ length: 10000 }, () => [
        "host",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        at,
      ]),
    ];

    expect(clearRequestsSchema.safeParse({ requests }).success).toBe(true);
    expect(
      new TextEncoder().encode(JSON.stringify({ requests })).byteLength,
    ).toBeLessThan(2 * 1024 * 1024);
    expect(
      clearRequestsSchema.safeParse({ requests: [...requests, requests[0]] })
        .success,
    ).toBe(false);
  });
});
