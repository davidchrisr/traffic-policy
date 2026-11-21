import {
  monitorSelectionSchema,
  type MonitorSelection,
  type MonitorService,
  type MonitorSnapshot,
} from "@traffic-policy/contracts/dashboard";
import { ApiError } from "./client.ts";
import { RefreshRunner } from "./refresh-runner.ts";
import {
  DEFAULT_TRAFFIC_PERIOD,
  trafficPeriods,
  trafficWindow,
} from "./traffic-period.ts";

type NamedScope = {
  kind: "domain" | "hostname";
  instanceId: string;
  name: string;
  key: string;
};

export type MonitorScope =
  | { kind: "all" }
  | { kind: "instance"; instanceId: string }
  | NamedScope
  | {
      kind: "dns";
      target: "domain" | "hostname";
      instanceId: string;
      name: string;
      key: string;
    }
  | { kind: "destination"; instanceId: string; peerIp: string; key: string }
  | ({ kind: "service" } & Pick<
      MonitorService,
      "key" | "instanceId" | "direction" | "peerIp" | "protocol" | "port"
    >);

export interface MonitorViewState {
  scope: MonitorScope;
  period: string;
  since: number;
  model: MonitorSnapshot;
  roster: MonitorService[];
  names: MonitorSnapshot["names"];
  namesTruncated: boolean;
  rosterPolicy: Pick<
    MonitorSnapshot,
    "instances" | "rules" | "ruleSets" | "localNetworks" | "status"
  >;
  unregistered: MonitorSnapshot["unregistered"];
  reviews: MonitorSnapshot["reviews"];
  servicesTruncated: boolean;
  dnsDenials: MonitorSnapshot["dnsDenials"];
  dnsDenialsLimited: boolean;
  hasScopedDenials: boolean;
  busy: boolean;
  // A whole-period event scan is running, and when the kept whole-period summary of this view was
  // scanned.
  scanning: boolean;
  scannedAt: number | null;
  // Why the last whole-period scan of this view failed; polls keep it, unlike error.
  scanError: string;
  error: string;
  hasMeasurements: boolean;
  hasRoster: boolean;
  rosterStale: boolean;
}

// Polls refresh the event summary at most this often; user changes refresh it at once.
const EVENT_SUMMARY_REFRESH_MS = 15000;

const FULL_SCAN_TIMEOUT_MS = 60000;

type Loader = (
  query: URLSearchParams,
  signal: AbortSignal,
) => Promise<MonitorSnapshot>;

function selection(scope: MonitorScope): MonitorSelection {
  switch (scope.kind) {
    case "all":
    case "dns":
      return {};
    case "instance":
      return { instanceId: scope.instanceId };
    case "destination":
      return { instanceId: scope.instanceId, peerIp: scope.peerIp };
    case "domain":
      return { instanceId: scope.instanceId, domain: scope.name };
    case "hostname":
      return { instanceId: scope.instanceId, hostname: scope.name };
    case "service":
      return {
        instanceId: scope.instanceId,
        peerIp: scope.peerIp,
        direction: scope.direction,
        protocol: scope.protocol,
        port: scope.port,
      };
  }
}

function rosterFields(snapshot: MonitorSnapshot) {
  const { instances, rules, ruleSets, localNetworks, status, unregistered } =
    snapshot;

  return {
    roster: snapshot.services,
    names: snapshot.names,
    namesTruncated: snapshot.namesTruncated,
    rosterPolicy: { instances, rules, ruleSets, localNetworks, status },
    unregistered,
    reviews: snapshot.reviews,
    servicesTruncated: snapshot.servicesTruncated,
    dnsDenials: snapshot.dnsDenials,
    dnsDenialsLimited: snapshot.dnsDenialsLimited,
  };
}

export class MonitorView {
  private state: MonitorViewState;
  private loadedView: string;
  private loadedPeriod: string;
  private pendingRoster: {
    snapshot: MonitorSnapshot;
    view: string;
    period: string;
  } | null = null;
  private listeners = new Set<(state: MonitorViewState) => void>();
  private timer: ReturnType<typeof setInterval> | undefined;
  private started = false;
  private disposed = false;
  private scheduled = false;
  // The last event summary, kept for the view it was loaded for between its refreshes. A
  // whole-period summary is kept until the view changes or the period is scanned again.
  private summary: {
    view: string;
    at: number;
    full: boolean;
    value: MonitorSnapshot["eventSummary"];
  } | null = null;
  private fullScan: { view: string; controller: AbortController } | null = null;
  private runner: RefreshRunner<{
    model: MonitorSnapshot;
    roster: MonitorSnapshot;
    view: string;
    period: string;
  }>;

  constructor(
    initial: MonitorSnapshot,
    private readonly load: Loader,
    private readonly now = Date.now,
    // The period `initial` was loaded for.
    period = { period: DEFAULT_TRAFFIC_PERIOD, since: now() },
  ) {
    this.state = {
      scope: { kind: "all" },
      ...period,
      model: initial,
      ...rosterFields(initial),
      hasScopedDenials: false,
      busy: false,
      scanning: false,
      scannedAt: null,
      scanError: "",
      error: "",
      hasMeasurements: true,
      hasRoster: true,
      rosterStale: false,
    };
    this.loadedPeriod = this.periodKey();
    this.loadedView = this.viewKey();
    this.runner = new RefreshRunner({
      onValue: (next) => {
        if (next.view !== this.viewKey()) return;
        this.loadedView = next.view;
        this.loadedPeriod = next.period;
        let model = next.model;
        const kept = this.summary?.view === next.view ? this.summary : null;

        if (model.eventSummary && !kept?.full)
          this.summary = {
            view: next.view,
            at: this.now(),
            full: false,
            value: model.eventSummary,
          };
        else if (kept) model = { ...model, eventSummary: kept.value };

        this.publish({
          model,
          ...rosterFields(next.roster),
          hasScopedDenials: next.model !== next.roster,
          rosterStale: false,
          error: "",
        });

        this.reconcileNameSelection();
      },
      onError: (failure) => {
        const error =
          failure instanceof Error && failure.name === "TimeoutError"
            ? "Traffic refresh timed out. Try again."
            : "Traffic could not be refreshed. Try again.";

        const roster = this.pendingRoster;

        if (roster && roster.view === this.viewKey()) {
          this.loadedPeriod = roster.period;
          this.publish({
            ...rosterFields(roster.snapshot),
            hasScopedDenials: false,
            rosterStale: false,
            error,
          });
          this.reconcileNameSelection();
        } else {
          this.publish({ rosterStale: true, error });
        }
      },
      onBusy: (busy) => {
        this.pendingRoster = null;
        this.publish({ busy });
      },
    });
  }
  get snapshot(): MonitorViewState {
    return this.state;
  }
  subscribe(listener: (state: MonitorViewState) => void) {
    this.listeners.add(listener);
    listener(this.state);

    return () => {
      this.listeners.delete(listener);
    };
  }
  private periodKey() {
    return JSON.stringify([
      this.state.period,
      this.state.period === "from-now" ? this.state.since : null,
    ]);
  }
  private viewKey(scope = this.state.scope) {
    return JSON.stringify([this.periodKey(), selection(scope)]);
  }
  private publish(patch: Partial<MonitorViewState>) {
    this.state = { ...this.state, ...patch };

    // A view change abandons a whole-period scan of the previous view.
    if (this.fullScan && this.fullScan.view !== this.viewKey())
      this.fullScan.controller.abort(
        new DOMException("Scan superseded", "AbortError"),
      );
    this.state = {
      ...this.state,
      hasMeasurements:
        this.state.scope.kind !== "dns" && this.loadedView === this.viewKey(),
      hasRoster: this.loadedPeriod === this.periodKey(),
      scannedAt:
        this.summary?.full && this.summary.view === this.viewKey()
          ? this.summary.at
          : null,
    };

    for (const listener of this.listeners) listener(this.state);
  }
  private schedule() {
    if (!this.started || this.scheduled || this.disposed) return;
    this.scheduled = true;
    queueMicrotask(() => {
      this.scheduled = false;

      if (!this.disposed) void this.refresh();
    });
  }
  selectName(scope: NamedScope) {
    const canHaveMeasurements =
      scope.name !== "." &&
      (!this.state.hasRoster ||
        this.state.namesTruncated ||
        this.state.names.some(
          (name) =>
            name.instanceId === scope.instanceId &&
            (scope.kind === "hostname"
              ? name.hostname
              : (name.domain ?? name.hostname)) === scope.name,
        ));

    this.select(
      canHaveMeasurements
        ? scope
        : { ...scope, kind: "dns", target: scope.kind },
    );
  }

  private reconcileNameSelection() {
    const scope = this.state.scope;

    if (scope.kind === "dns") this.selectName({ ...scope, kind: scope.target });
    else if (scope.kind === "domain" || scope.kind === "hostname")
      this.selectName(scope);
  }

  select(scope: MonitorScope) {
    const normalized = monitorSelectionSchema.parse(selection(scope));
    let next: MonitorScope;

    switch (scope.kind) {
      case "all":
        next = { kind: "all" };
        break;
      case "dns":
        next = scope;
        break;
      case "instance":
        next = { kind: "instance", instanceId: normalized.instanceId! };
        break;
      case "domain":
      case "hostname":
        next = {
          kind: scope.kind,
          instanceId: normalized.instanceId!,
          name:
            scope.kind === "domain" ? normalized.domain! : normalized.hostname!,
          key: scope.key,
        };
        break;
      case "destination":
        next = {
          kind: "destination",
          instanceId: normalized.instanceId!,
          peerIp: normalized.peerIp!,
          key: scope.key,
        };
        break;
      case "service":
        next = {
          kind: "service",
          instanceId: normalized.instanceId!,
          peerIp: normalized.peerIp!,
          direction: normalized.direction!,
          protocol: normalized.protocol!,
          port: normalized.port!,
          key: scope.key,
        };
        break;
    }

    if (this.viewKey(next) === this.viewKey()) {
      const current = this.state.scope;

      if (
        current.kind !== next.kind ||
        (current.kind === "dns" &&
          next.kind === "dns" &&
          current.key !== next.key)
      )
        this.publish({ scope: next });

      return;
    }

    this.publish({ scope: next, error: "", scanError: "" });
    this.schedule();
  }
  setPeriod(period: string) {
    if (
      period !== "from-now" &&
      !trafficPeriods.some((item) => item.value === period)
    )
      throw new Error("Unknown traffic period");

    if (period === this.state.period) return;
    this.publish({ period, error: "", scanError: "" });
    this.schedule();
  }
  setSince(since: number) {
    if (since === this.state.since) return;
    this.publish(
      this.state.period === "from-now" ? { since, scanError: "" } : { since },
    );

    if (this.state.period === "from-now") this.schedule();
  }
  start() {
    if (this.started || this.disposed) return;
    this.started = true;
    void this.refresh();
    this.timer = setInterval(() => {
      void this.refresh(false);
    }, 5000);
  }
  refresh(supersede = true): Promise<void> {
    if (this.disposed) return Promise.resolve();

    if (supersede) this.publish({ error: "" });

    const view = this.viewKey(),
      period = this.periodKey(),
      scope = this.state.scope,
      scoped = scope.kind !== "all" && scope.kind !== "dns",
      named = scope.kind === "domain" || scope.kind === "hostname";

    const { window, query } = this.query();
    const kept = this.summary?.view === view ? this.summary : null;

    if (
      scoped &&
      !kept?.full &&
      (supersede || !kept || this.now() - kept.at >= EVENT_SUMMARY_REFRESH_MS)
    )
      query.set("events", "recent");

    return this.runner.run(async (signal) => {
      const measurementRead = this.load(query, signal);

      const rosterRead = scoped
        ? this.load(new URLSearchParams(window), signal).then((snapshot) => {
            if (named && !signal.aborted)
              this.pendingRoster = { snapshot, view, period };

            return snapshot;
          })
        : null;

      try {
        const [model, roster] = await Promise.all([
          measurementRead,
          rosterRead,
        ]);

        return { model, roster: roster ?? model, view, period };
      } catch (failure) {
        // Give DNS evidence the rest of the refresh deadline if named measurements fail first.
        if (named && rosterRead) await rosterRead.catch(() => null);

        throw failure;
      }
    }, supersede);
  }
  // Summarizes the selected scope's events over the whole period, beyond the newest 100,000 events
  // a recent summary reads, outside the refresh batches so polls continue meanwhile.
  async scanWholePeriod(): Promise<void> {
    if (
      this.disposed ||
      this.state.scope.kind === "all" ||
      this.state.scope.kind === "dns"
    )
      return;
    this.fullScan?.controller.abort(
      new DOMException("Scan superseded", "AbortError"),
    );
    const view = this.viewKey();
    const controller = new AbortController();
    const scan = { view, controller };
    this.fullScan = scan;
    this.publish({ scanning: true, scanError: "" });
    const { query } = this.query();
    query.set("events", "full");

    try {
      const model = await this.load(
        query,
        AbortSignal.any([
          controller.signal,
          AbortSignal.timeout(FULL_SCAN_TIMEOUT_MS),
        ]),
      );

      if (view === this.viewKey() && model.eventSummary) {
        this.summary = {
          view,
          at: this.now(),
          full: true,
          value: model.eventSummary,
        };

        if (this.loadedView === view)
          this.publish({
            model: { ...this.state.model, eventSummary: model.eventSummary },
          });
      }
    } catch (failure) {
      if (!controller.signal.aborted && !this.disposed)
        this.publish({
          scanError:
            failure instanceof Error && failure.name === "TimeoutError"
              ? "The whole-period scan timed out. Select a shorter period."
              : failure instanceof ApiError
                ? failure.message
                : "The whole-period scan failed. Try again.",
        });
    } finally {
      if (this.fullScan === scan) {
        this.fullScan = null;

        if (!this.disposed) this.publish({ scanning: false });
      }
    }
  }
  private query() {
    const window = trafficWindow(
      this.state.period,
      this.now(),
      this.state.since,
    );

    const query = new URLSearchParams(window);

    for (const [key, value] of Object.entries(selection(this.state.scope)))
      query.set(key, value === null ? "null" : String(value));

    return { window, query };
  }
  dispose() {
    this.fullScan?.controller.abort(
      new DOMException("View closed", "AbortError"),
    );
    this.disposed = true;
    clearInterval(this.timer);
    this.runner.dispose();
    this.listeners.clear();
  }
}
