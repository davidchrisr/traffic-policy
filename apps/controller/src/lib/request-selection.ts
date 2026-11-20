import {
  REQUEST_PAGE_SIZE,
  type RequestIndexEntry,
  type RequestReference,
} from "@traffic-policy/contracts/dashboard";

export const requestKey = (request: RequestReference) =>
  JSON.stringify(request);

// Polls keep the order of surviving entries and append new arrivals.
export function reconcileRequestIndex(
  current: RequestIndexEntry[],
  latest: RequestIndexEntry[],
): RequestIndexEntry[] {
  const remaining = new Map(
    latest.map((entry) => [requestKey(entry.request), entry]),
  );

  const ordered: RequestIndexEntry[] = [];

  for (const entry of current) {
    const key = requestKey(entry.request);
    const kept = remaining.get(key);

    if (kept) {
      ordered.push(kept);
      remaining.delete(key);
    }
  }

  return ordered.concat([...remaining.values()]);
}

export interface RequestGroup {
  key: string;
  instanceId: string | null;
  entries: RequestIndexEntry[];
  pageEntries: RequestIndexEntry[];
  page: number;
  pageCount: number;
}

export function requestGroups(
  queue: RequestIndexEntry[],
  state: RequestIndexEntry["state"],
  pages: Readonly<Record<string, number>>,
): RequestGroup[] {
  const grouped = new Map<string, RequestIndexEntry[]>();

  for (const entry of queue) {
    if (entry.state !== state) continue;
    const key = entry.instanceId ?? "hosts";
    const entries = grouped.get(key);

    if (entries) entries.push(entry);
    else grouped.set(key, [entry]);
  }

  return [...grouped].map(([key, entries]) => {
    const pageCount = Math.ceil(entries.length / REQUEST_PAGE_SIZE);
    const page = Math.max(0, Math.min(pages[key] ?? 0, pageCount - 1));

    return {
      key,
      instanceId: entries[0]!.instanceId,
      entries,
      page,
      pageCount,
      pageEntries: entries.slice(
        page * REQUEST_PAGE_SIZE,
        (page + 1) * REQUEST_PAGE_SIZE,
      ),
    };
  });
}

export function selectRequests(
  selection: ReadonlySet<string>,
  entries: RequestIndexEntry[],
  checked: boolean,
) {
  const next = new Set(selection);

  for (const entry of entries) {
    const key = requestKey(entry.request);

    if (checked) next.add(key);
    else next.delete(key);
  }

  return next;
}

// Even with every group collapsed, an empty page read refreshes status and policy.
export function requestBatches(
  groups: RequestGroup[],
  expanded: ReadonlySet<string>,
  focused: RequestReference | null,
) {
  const batches = groups.flatMap((group) =>
    expanded.has(group.key)
      ? [group.pageEntries.map((entry) => entry.request)]
      : [],
  );

  if (
    focused &&
    !batches.some((batch) =>
      batch.some((request) => requestKey(request) === requestKey(focused)),
    )
  )
    batches.push([focused]);

  if (!batches.length) batches.push([]);

  return batches;
}

export function selectionState(
  selection: ReadonlySet<string>,
  entries: RequestIndexEntry[],
) {
  const count = entries.filter((entry) =>
    selection.has(requestKey(entry.request)),
  ).length;

  return {
    count,
    checked: entries.length > 0 && count === entries.length,
    indeterminate: count > 0 && count < entries.length,
  };
}
