<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { SvelteSet } from "svelte/reactivity";
  import { page } from "$app/state";
  import { Ban, RefreshCw, ChevronDown, ChevronRight } from "@lucide/svelte";
  import type { PageProps } from "./$types";
  import {
    requestNamesSchema,
    requestSuggestionsSchema,
    requestsSnapshotSchema,
    type RequestNames,
    type RequestsView,
    REQUEST_PAGE_SIZE,
    clearRequestsResultSchema,
    type RequestIndexEntry,
    type RequestReference,
  } from "@traffic-policy/contracts/dashboard";
  import { RefreshRunner } from "#lib/refresh-runner.ts";
  import { RequestIndexRefresh } from "#lib/request-index-refresh.ts";
  import { api } from "#lib/client.ts";
  import { Button } from "#lib/components/ui/button/index.ts";
  import { Badge } from "#lib/components/ui/badge/index.ts";
  import RuleEditor from "#lib/components/RuleEditor.svelte";
  import { requestPeer, type RequestPeer } from "#lib/request-peer.ts";
  import InspectorPanel from "#lib/components/InspectorPanel.svelte";
  import type { RuleDraft } from "@traffic-policy/contracts/dashboard";
  import StatusLine from "#lib/components/StatusLine.svelte";
  import Time from "#lib/components/Time.svelte";
  import DirectionIcon from "#lib/components/DirectionIcon.svelte";
  import DottedName from "#lib/components/DottedName.svelte";
  import RuleDecision from "#lib/components/RuleDecision.svelte";
  import { policyTree, ruleName } from "#lib/rule-state.ts";
  import {
    decideTraffic,
    dnsAddressRefusal,
    serviceLabel,
    subjectContext,
  } from "@traffic-policy/core";
  import {
    instanceInputSchema,
    ipSchema,
    type Rule,
  } from "@traffic-policy/contracts";
  import * as Dialog from "#lib/components/ui/dialog/index.ts";
  import { Input } from "#lib/components/ui/input/index.ts";
  import { Label } from "#lib/components/ui/label/index.ts";
  import Choice from "#lib/components/Choice.svelte";
  import { Checkbox } from "#lib/components/ui/checkbox/index.ts";
  import {
    requestKey,
    reconcileRequestIndex,
    requestGroups,
    requestBatches,
    type RequestGroup,
    selectRequests,
    selectionState,
  } from "#lib/request-selection.ts";

  type Request = (typeof data.requests)[number];

  // A Request a rule decides; host Requests are decided by registering the host.
  type RuleRequest = Exclude<Request, { kind: "host" }>;

  interface RequestNavigation {
    view: RequestsView;
    state: RequestIndexEntry["state"];
    pages: Readonly<Record<string, number>>;
    expanded: ReadonlySet<string>;
  }

  interface RequestRead {
    snapshot: typeof data;
    navigation: RequestNavigation;
    reloaded: boolean;
    missing: ReadonlySet<string>;
  }

  let { data }: PageProps = $props();

  // Kept in a mustache so formatting cannot move or drop the spaces around it.
  const separator = " · ";

  // Follows the root question "."; a mustache keeps its leading space.
  const rootLabel = " DNS root";

  // A stalled suggestions read would otherwise hold every decision on the page.
  const SUGGESTIONS_TIMEOUT_MS = 10_000;

  let model = $state.raw(untrack(() => data)),
    filter = $state<RequestIndexEntry["state"]>("needs-review"),
    selected = $state<string | null>(null),
    inspectorOpen = $state(false),
    error = $state("");

  let queue = $state.raw<RequestIndexEntry[]>(
      untrack(() => {
        if (data.queue === null)
          throw new Error("The request index is missing");

        return data.queue;
      }),
    ),
    checked = $state.raw<Set<string>>(new Set()),
    groupPages = $state.raw<Record<string, number>>({}),
    clearOpen = $state(false),
    clearError = $state(""),
    clearing = $state(false),
    clearedMessage = $state(""),
    expanded = $state.raw<Set<string>>(new SvelteSet());

  function toggleGroup(group: string) {
    const next = new SvelteSet(expanded);

    if (next.has(group)) next.delete(group);
    else next.add(group);
    expanded = next;
  }

  const groups = $derived.by(() => {
    const grouped = new Map(
      requestGroups(queue, filter, groupPages).map((group) => [
        group.key,
        group,
      ]),
    );

    const definitions = [
      { key: "hosts", name: "Unregistered hosts" },
      ...model.instances.map((instance) => ({
        key: instance.id,
        name: instance.name,
      })),
    ];

    return definitions.flatMap((definition) => {
      const group = grouped.get(definition.key);

      return group ? [{ ...group, name: definition.name }] : [];
    });
  });

  const selection = $derived(
    queue.filter(
      (entry) =>
        entry.state === "needs-review" &&
        checked.has(requestKey(entry.request)),
    ),
  );

  const selectable = $derived(filter === "needs-review");

  const reviewQueue = $derived(
    queue.filter((entry) => entry.state === "needs-review"),
  );

  const reference = (request: Request): RequestReference => [
    request.kind,
    request.id,
    request.firstAt,
  ];

  function select(entries: RequestIndexEntry[], value: boolean) {
    checked = selectRequests(checked, entries, value);
    clearedMessage = "";
  }

  function selectRow(request: Request, value: boolean) {
    select(
      [
        {
          request: reference(request),
          instanceId: request.kind === "host" ? null : request.instanceId,
          state: "needs-review",
        },
      ],
      value,
    );
  }

  function goToPage(group: RequestGroup, next: number) {
    if (
      focused &&
      (focused.kind === "host" ? null : focused.instanceId) === group.instanceId
    ) {
      selected = null;
      inspectorOpen = false;
    }

    groupPages = { ...groupPages, [group.key]: next };
  }

  let open = $state(false),
    scope = $state<Partial<RuleDraft> | null>(null),
    editing = $state.raw<Rule | null>(null),
    amend = $state.raw<{ dnsDestinations: string[] } | null>(null);

  // Only the selected tab's view is loaded: dismissed hosts or the main list.
  const view = $derived<RequestsView>(
    filter === "dismissed" ? "dismissed" : "main",
  );

  const ready = $derived(model.view === view);

  // The draft's peer choices and the address it is for, while deciding a connection Request.
  let peerChoices = $state.raw<RequestPeer[]>([]),
    suggestionsComplete = $state(true),
    peerAddress = $state<string | null>(null),
    deciding = $state<string | null>(null);

  const visibleRows = $derived(
    new Map(
      ready
        ? model.requests
            .filter((request) => request.state === filter)
            .map((request) => [requestKey(reference(request)), request])
        : [],
    ),
  );

  const stateLabels: Record<(typeof data.requests)[number]["state"], string> = {
    "needs-review": "Needs review",
    dismissed: "Dismissed",
  };

  const focused = $derived(
    model.requests.find((request) => request.id === selected),
  );

  const tabs = [
    { value: "needs-review", label: "Needs review" },
    { value: "dismissed", label: "Dismissed" },
  ] as const;

  const sourceLabels: Record<RequestNames["names"][number]["source"], string> =
    {
      dns: "DNS answer",
      tls: "TLS",
      http: "HTTP",
    };

  let names = $state.raw<RequestNames["names"] | null>(null),
    namesError = $state("");

  // Loaded when a request is selected; the lookup scans retained DNS and connection records.
  $effect(() => {
    const id = selected;
    const controller = new AbortController();

    names = null;
    namesError = "";

    const request = untrack(() =>
      model.requests.find((value) => value.id === id),
    );

    if (!id || request?.kind !== "connection") return;
    api(
      `requests/${encodeURIComponent(id)}/names`,
      "GET",
      undefined,
      controller.signal,
    )
      .then((value) => {
        names = requestNamesSchema.parse(value).names;
      })
      .catch(() => {
        if (!controller.signal.aborted)
          namesError = "Names could not be loaded. Select the request again.";
      });

    return () => controller.abort();
  });

  // Allow rules for a name seen at the request's address that would decide it if they admitted the
  // address as a DNS answer, for the request's latest client.
  const refusing = $derived.by(() => {
    const request = focused;

    if (!request || request.kind !== "connection" || !names) return [];

    const context = request.clients[0]
      ? subjectContext(
          policyTree(model.instances, model.rules, model.ruleSets),
          request.clients[0].address,
        )
      : null;

    if (!context) return [];

    const found: {
      rule: Rule;
      name: string;
      reason: "outside" | "not-public";
    }[] = [];

    for (const { hostname } of names)
      for (const { rule, reason } of decideTraffic(
        model.rules,
        context,
        request,
        model.localNetworks,
        Date.now(),
        hostname,
      ).refused)
        if (
          rule.action === "allow" &&
          !found.some((entry) => entry.rule.id === rule.id)
        )
          found.push({ rule, name: hostname, reason });

    return found;
  });

  let refreshing = $state(false);

  let loadedNavigation: RequestNavigation | null = null;

  // Installs a snapshot; a selected Request that is not in its view closes the inspector.
  function install(
    next: typeof data,
    navigation?: RequestNavigation,
    missing?: ReadonlySet<string>,
  ) {
    if (next.queue !== null || missing?.size) {
      const instances = new Set(next.instances.map((instance) => instance.id));

      queue = (next.queue ?? queue).filter(
        (entry) =>
          (entry.instanceId === null || instances.has(entry.instanceId)) &&
          !missing?.has(requestKey(entry.request)),
      );
      checked = new Set(selection.map((entry) => requestKey(entry.request)));

      const clamped = requestGroups(queue, filter, groupPages).filter(
        (group) => (groupPages[group.key] ?? 0) !== group.page,
      );

      if (clamped.length) {
        const pages = {
          ...groupPages,
          ...Object.fromEntries(
            clamped.map((group) => [group.key, group.page]),
          ),
        };

        // The read plan already used the valid pages for this index.
        if (!missing?.size && navigation?.pages === groupPages)
          loadedNavigation = { ...navigation, pages };
        groupPages = pages;
      }
    }

    const previous = focused;

    const kept = next.requests.find(
      (request) =>
        request.id === selected &&
        (!previous ||
          requestKey(reference(request)) === requestKey(reference(previous))),
    );

    model = next;

    if (
      selected !== null &&
      (!kept || (kept.state === "dismissed") !== (next.view === "dismissed"))
    ) {
      selected = null;
      inspectorOpen = false;
    }
  }

  // A tab that hides the selected Request closes the inspector.
  function choose(tab: (typeof tabs)[number]["value"]) {
    if (tab === filter) return;

    if (focused && focused.state !== tab) {
      selected = null;
      inspectorOpen = false;
    }

    checked = new Set();
    groupPages = {};
    clearedMessage = "";
    filter = tab;
  }

  const indexRefresh = new RequestIndexRefresh();

  const runner = new RefreshRunner<RequestRead>({
    onValue: ({ snapshot, navigation, reloaded, missing }) => {
      install(snapshot, navigation, missing);

      if (snapshot.queue !== null) indexRefresh.installed();

      if (reloaded && host !== null && selected === host) {
        const linked = snapshot.requests.find(
          (request) => request.kind === "host" && request.clientIp === host,
        );

        if (linked?.kind === "host") revealHost(linked);
      }

      error = "";
    },
    onError: () => {
      error = "Requests could not be refreshed. Try again.";
    },
    onBusy: (busy) => {
      refreshing = busy;
    },
  });

  function inspect(request: Request) {
    const changed = selected !== request.id;
    selected = request.id;
    inspectorOpen = true;

    // Replan an in-flight read with this reference pinned, even if its page has shifted.
    if (changed && refreshing) void refresh();
  }

  // The host a Monitor link names, which every refresh keeps loading.
  const host = $derived(
    ipSchema.nullable().parse(page.url.searchParams.get("host")),
  );

  const missingHost = $derived(
    host !== null &&
      !model.requests.some(
        (request) => request.kind === "host" && request.clientIp === host,
      )
      ? host
      : null,
  );

  function revealHost(request: Extract<Request, { kind: "host" }>) {
    filter = request.state;
    selected = request.id;
    inspectorOpen = true;

    const hosts = requestGroups(queue, request.state, groupPages).find(
      (group) => group.key === "hosts",
    );

    const position = hosts?.entries.findIndex(
      (entry) => requestKey(entry.request) === requestKey(reference(request)),
    );

    if (position !== undefined && position >= 0) {
      const nextPage = Math.floor(position / REQUEST_PAGE_SIZE);

      if ((groupPages.hosts ?? 0) !== nextPage)
        groupPages = { ...groupPages, hosts: nextPage };
    }

    if (!expanded.has("hosts"))
      expanded = new SvelteSet([...expanded, "hosts"]);
  }

  // Loads the selected tab's view.
  function refresh(
    supersede = true,
    reset = false,
    navigation: RequestNavigation = {
      view,
      state: filter,
      pages: groupPages,
      expanded,
    },
  ) {
    if (clearing && !reset) return Promise.resolve();
    const wantedHost = host;
    const reload = indexRefresh.request(reset, model.view !== navigation.view);
    const currentQueue = queue;
    const currentRevision = model.queueRevision;
    const focusedReference = focused ? reference(focused) : null;

    return runner.run(async (signal) => {
      const planPages = (index: RequestIndexEntry[]) =>
        requestBatches(
          requestGroups(index, navigation.state, navigation.pages),
          navigation.expanded,
          focusedReference,
        );

      const readPage = async (
        requests: RequestReference[],
        queueRevision?: string,
      ) =>
        requestsSnapshotSchema.parse(
          await api(
            "requests/page",
            "POST",
            {
              requests,
              view: navigation.view,
              host: wantedHost,
              queueRevision,
            },
            signal,
          ),
        );

      const query = new URLSearchParams({
        indexOnly: "true",
        view: navigation.view,
      });

      if (wantedHost !== null) query.set("host", wantedHost);

      const concurrency = 8;
      let plan = reload ? [] : planPages(currentQueue);
      let batches = plan.slice(concurrency);
      const firstWave = reload ? [[]] : plan.slice(0, concurrency);

      const initial = reload
        ? [
            api(`requests?${query}`, "GET", undefined, signal).then(
              (response) => requestsSnapshotSchema.parse(response),
            ),
          ]
        : firstWave.map((requests, position) =>
            readPage(requests, position === 0 ? currentRevision : undefined),
          );

      // Some sibling reads may be unneeded after replanning. Handle their failures immediately.
      const settled = Promise.allSettled(initial);
      const first = await initial[0]!;

      if (reload && first.queue === null)
        throw new Error("The request index is missing");

      const index =
        first.queue && !reload
          ? reconcileRequestIndex(currentQueue, first.queue)
          : first.queue;

      const responses: (typeof data)[] = [];

      if (index === null) {
        responses.push(first, ...(await Promise.all(initial.slice(1))));
      } else {
        // Reuse speculative reads only if they covered the new page in the same snapshot revision.
        const results = await settled;

        const available = new Map(
          results.flatMap((read, position) => {
            if (
              read.status !== "fulfilled" ||
              read.value.queueRevision !== first.queueRevision
            )
              return [];

            const requests = firstWave[position]!;

            const returned = new Set(
              read.value.requests.map((row) => requestKey(reference(row))),
            );

            const survivors = requests.filter((request) =>
              returned.has(requestKey(request)),
            );

            const covered =
              survivors.length === requests.length
                ? [requests]
                : [requests, survivors];

            return covered.map(
              (batch) => [JSON.stringify(batch), read.value] as const,
            );
          }),
        );

        batches = [];
        plan = planPages(index);

        for (const requests of plan) {
          const read = available.get(JSON.stringify(requests));

          if (read) responses.push(read);
          else batches.push(requests);
        }
      }

      for (let start = 0; start < batches.length; start += concurrency) {
        responses.push(
          ...(await Promise.all(
            batches
              .slice(start, start + concurrency)
              .map((requests) => readPage(requests)),
          )),
        );
      }

      const next = responses[responses.length - 1]!;

      if (
        responses.some(
          (response) =>
            response.status.desiredRevision !== first.status.desiredRevision,
        )
      )
        throw new Error("Policy changed during the request read");

      const rows = new Map(
        responses
          .flatMap((response) =>
            response.requests.filter(
              (request) =>
                response === next ||
                request.kind !== "host" ||
                request.clientIp !== wantedHost,
            ),
          )
          .map((request) => [requestKey(reference(request)), request]),
      );

      const missing = new SvelteSet<string>();

      if (
        responses.some(
          (response) => response.queueRevision !== first.queueRevision,
        )
      ) {
        for (const requests of plan)
          for (const reference of requests) {
            const key = requestKey(reference);

            if (!rows.has(key)) missing.add(key);
          }
      }

      return {
        snapshot: {
          ...next,
          requests: [...rows.values()],
          queue: index,
          // A row read can see newer membership. Only advance to the revision of the index read.
          queueRevision: first.queueRevision,
        },
        navigation,
        reloaded: reload,
        missing,
      };
    }, supersede);
  }

  // Page and tab changes supersede the previous read.
  $effect(() => {
    const navigation = { view, state: filter, pages: groupPages, expanded };

    untrack(() => {
      const loaded = loadedNavigation;
      loadedNavigation = null;

      if (
        loaded?.view !== navigation.view ||
        loaded.state !== navigation.state ||
        loaded.pages !== navigation.pages ||
        loaded.expanded !== navigation.expanded
      )
        void refresh(true, false, navigation);
    });
  });

  // Each load, including one for a link to another host from this page, replaces the Requests.
  // Monitor links here with an unregistered host: open its Request, which the load includes
  // however old it is.
  $effect(() => {
    const next = data;

    untrack(() => {
      // A poll still loading for the previous URL must not replace this load.
      runner.cancel();
      install(next);

      const linked = model.requests.find(
        (request) => request.kind === "host" && request.clientIp === host,
      );

      if (linked?.kind === "host") {
        revealHost(linked);
      } else if (host !== null) {
        // The linked host has no Request; keep no other Request open in its place.
        selected = null;
        inspectorOpen = false;
      }

      // A load holds the main list; with Dismissed selected, load that view instead.
      void refresh();
    });
  });

  onMount(() => {
    const timer = setInterval(() => {
      void refresh(false);
    }, 5000);

    return () => {
      clearInterval(timer);
      runner.dispose();
    };
  });

  // Decides a Request for its instance, or for one of its clients' addresses.
  async function decide(
    request: RuleRequest,
    action: "allow" | "block",
    address: string | null = null,
  ) {
    if (deciding) return;
    deciding = request.id;
    error = "";

    try {
      let peer: RuleDraft["peer"];
      peerChoices = [];
      suggestionsComplete = true;
      peerAddress = request.kind === "connection" ? request.peerIp : null;

      // Hostname rules apply to outgoing traffic only, so other connections keep the IP address.
      if (request.kind === "connection" && request.direction === "outgoing") {
        const query =
          address === null ? "" : `?client=${encodeURIComponent(address)}`;

        const observed = requestSuggestionsSchema.parse(
          await api(
            `requests/${encodeURIComponent(request.id)}/suggestions${query}`,
            "GET",
            undefined,
            AbortSignal.timeout(SUGGESTIONS_TIMEOUT_MS),
          ),
        );

        const suggestion = requestPeer(
          request.peerIp,
          observed,
          dnsAddressRefusal(
            { dnsDestinations: null },
            request.peerIp,
            model.localNetworks,
          ) === null,
        );

        peer = suggestion.peer;
        peerChoices = suggestion.choices;
        suggestionsComplete = observed.complete;
      } else if (request.kind === "connection")
        peer = { kind: "ip", value: request.peerIp };
      else
        peer =
          request.question === "."
            ? { kind: "any" }
            : { kind: "hostname", value: request.question };

      editing = null;
      amend = null;
      scope = {
        action,
        subject: address
          ? { kind: "address", value: address }
          : { kind: "instance", instanceId: request.instanceId },
        ...(request.kind === "dns"
          ? {
              direction: "outgoing",
              peer,
              protocol: null,
              ports: null,
            }
          : {
              direction: request.direction,
              peer,
              protocol: request.protocol,
              ports:
                request.port === null
                  ? null
                  : [{ start: request.port, end: request.port }],
            }),
      };
      open = true;
    } catch (failure) {
      error =
        failure instanceof Error && failure.name !== "TimeoutError"
          ? failure.message
          : "DNS names could not be loaded";
    } finally {
      deciding = null;
    }
  }

  function refusalText(
    rule: Rule,
    name: string,
    reason: "outside" | "not-public",
  ) {
    const why =
      reason === "outside"
        ? "outside the rule's networks"
        : "which is not a public address";

    const note = rule.dnsDestinations
      ? ""
      : " Listing a network limits the rule to its listed networks, so it no longer allows public addresses.";

    return `${name} resolves to this address, ${why}, so ${ruleName(rule)} does not apply.${note}`;
  }

  // An address is its own scope unless it is exactly one of its instance's addresses.
  const ownAddress = (request: RuleRequest, address: string) =>
    model.instances
      .find((instance) => instance.id === request.instanceId)
      ?.addresses.includes(address) ?? false;

  let registering = $state<string | null>(null),
    registerTarget = $state("new"),
    registerName = $state(""),
    registerAddress = $state(""),
    registerError = $state(""),
    registerSaving = $state(false);

  function register(address: string) {
    registering = address;
    registerTarget = "new";
    registerName = "";
    registerAddress = address;
    registerError = "";
  }

  // Rules written for exactly the registered address move to a new instance of its own. Added to
  // an instance with other addresses, they would apply to all of them, so saving is refused.
  const promoted = $derived(
    model.rules.filter(
      (rule) =>
        rule.subject.kind === "address" &&
        rule.subject.value === registerAddress.trim(),
    ),
  );

  async function saveRegistration() {
    if (registerSaving) return;
    registerError = "";

    const existing = model.instances.find(
      (instance) => instance.id === registerTarget,
    );

    const parsed = instanceInputSchema.safeParse(
      existing
        ? {
            name: existing.name,
            addresses: [...existing.addresses, registerAddress.trim()],
          }
        : { name: registerName, addresses: [registerAddress.trim()] },
    );

    if (!parsed.success) {
      registerError = parsed.error.issues[0]?.message ?? "Review the values.";

      return;
    }

    registerSaving = true;

    try {
      // The controller assigns a new instance's identity.
      await api(
        existing ? `instances/${existing.id}` : "instances",
        existing ? "PUT" : "POST",
        {
          expectedRevision: model.status.desiredRevision,
          instance: parsed.data,
        },
      );
      registering = null;
      await refresh();
    } catch (failure) {
      registerError =
        failure instanceof Error
          ? failure.message
          : "The host could not be registered";
    } finally {
      registerSaving = false;
    }
  }

  let reviewing = $state<string | null>(null);

  // A dismissed host stops asking for review until it is restored; registering it still applies the
  // rules.
  async function review(address: string, action: "dismiss" | "restore") {
    if (reviewing) return;
    reviewing = address;
    error = "";

    try {
      await api(
        `requests/hosts/${encodeURIComponent(address)}/${action}`,
        "POST",
        {},
      );
      await refresh();
    } catch (failure) {
      error =
        failure instanceof Error
          ? failure.message
          : `The host Request could not be ${action === "dismiss" ? "dismissed" : "restored"}`;
    } finally {
      reviewing = null;
    }
  }

  async function clearSelected() {
    if (clearing || !selection.length) return;
    const requests = selection.map((entry) => entry.request);
    clearing = true;
    clearError = "";
    runner.cancel();

    try {
      const result = clearRequestsResultSchema.parse(
        await api("requests/clear", "POST", { requests }),
      );

      checked = new Set();
      clearOpen = false;
      clearedMessage = `Cleared ${result.cleared.toLocaleString()} ${result.cleared === 1 ? "request" : "requests"}.${result.skipped ? ` ${result.skipped.toLocaleString()} ${result.skipped === 1 ? "request had changed or was" : "requests had changed or were"} already removed.` : ""}`;
    } catch (failure) {
      clearError =
        failure instanceof Error
          ? failure.message
          : "Requests could not be cleared.";

      return;
    } finally {
      clearing = false;
    }

    await refresh();
  }

  // Opens the rule with the request's exact address added to its networks.
  function allowThrough(rule: Rule, address: string) {
    // A pending decision would replace this edit when its names arrive.
    if (deciding) return;
    peerChoices = [];
    peerAddress = null;
    editing = rule;
    amend = {
      dnsDestinations: [
        ...(rule.dnsDestinations ?? []),
        `${address}/${address.includes(":") ? 128 : 32}`,
      ],
    };
    scope = null;
    open = true;
  }
</script>

<svelte:head><title>Requests · Traffic Policy</title></svelte:head>
<header class="page-header">
  <h1 class="page-title">Requests</h1>
  <div class="header-actions">
    <StatusLine
      pending={model.status.pending}
      lastError={model.status.lastError as string | null}
      lastSeen={model.status.lastSeen as string | null}
    />
    <Button
      variant="ghost"
      size="icon"
      aria-label="Refresh requests"
      disabled={refreshing}
      onclick={() => refresh(true, true)}><RefreshCw size={16} /></Button
    >
  </div>
</header>
<div class="split-view">
  <section class="page-content" aria-busy={refreshing}>
    <div class="control-row mb-4">
      {#each tabs as item (item.value)}<Button
          variant={filter === item.value ? "selected" : "ghost"}
          size="sm"
          aria-pressed={filter === item.value}
          onclick={() => choose(item.value)}
          >{item.label}{#if item.value === "needs-review" && model.status.needsReview}<span
              class="muted numeric"
              >{model.status.needsReview.toLocaleString()}</span
            >{/if}</Button
        >{/each}
    </div>
    {#if error}<p class="field-error" role="alert">{error}</p>{/if}
    {#if clearedMessage}<p class="field-help mb-4" role="status">
        {clearedMessage}
      </p>{/if}
    {#if deciding}<p class="muted text-sm" role="status">
        Loading DNS names…
      </p>{/if}
    {#if missingHost}<p class="field-help mb-4" role="status">
        {missingHost} has no host Request. Registering the host or reaching the queue
        limit removes it.
      </p>{/if}
    {#if view === "main" && ready && model.retention.discarded !== "0"}<p
        class="field-help mb-4"
        role="status"
      >
        {model.retention.discarded} older pending {model.retention.discarded ===
        "1"
          ? "request was"
          : "requests were"} removed when the queue reached its limit.
      </p>{/if}
    {#if view === "main" && ready && model.retention.dnsOmitted !== "0"}<p
        class="field-help mb-4"
        role="status"
      >
        {BigInt(model.retention.dnsOmitted).toLocaleString()} denied DNS {model
          .retention.dnsOmitted === "1"
          ? "lookup"
          : "lookups"} over the rate limit {model.retention.dnsOmitted === "1"
          ? "wasn't"
          : "weren't"} recorded.
      </p>{/if}
    {#if ready && selectable && reviewQueue.length}<div
        class="control-row sticky top-0 z-10 mb-4 bg-background py-2"
        role="region"
        aria-label="Selected requests"
      >
        <span class="text-sm numeric"
          >{selection.length.toLocaleString()} selected</span
        >
        <Button
          variant="ghost"
          size="sm"
          disabled={clearing || selection.length === reviewQueue.length}
          onclick={() => select(reviewQueue, true)}
          >Select all {reviewQueue.length.toLocaleString()} requests</Button
        >
        <Button
          variant="outline"
          size="sm"
          disabled={clearing || !selection.length}
          onclick={() => {
            clearError = "";
            clearOpen = true;
          }}>Clear selected</Button
        >
        {#if selection.length}<Button
            variant="ghost"
            size="sm"
            disabled={clearing}
            onclick={() => {
              checked = new Set();
            }}>Deselect all</Button
          >{/if}
      </div>{/if}
    {#each groups as group (group.key)}
      {@const groupSelection = selectionState(checked, group.entries)}
      <section class="mb-4" aria-label={group.name}>
        <div class="control-row mb-2">
          {#if selectable}<Checkbox
              aria-label={`Select all ${group.entries.length.toLocaleString()} requests for ${group.name}`}
              checked={groupSelection.checked}
              indeterminate={groupSelection.indeterminate}
              disabled={clearing}
              onCheckedChange={(value) => select(group.entries, value)}
            />{/if}
          <h2 class="section-title">
            <button
              class="inline-flex items-center gap-2 text-left"
              aria-expanded={expanded.has(group.key)}
              onclick={() => toggleGroup(group.key)}
              >{#if expanded.has(group.key)}<ChevronDown
                  size={16}
                />{:else}<ChevronRight size={16} />{/if}{group.name}<span
                class="muted text-sm font-normal numeric"
                >{group.entries.length.toLocaleString()}
                {group.entries.length === 1 ? "request" : "requests"}</span
              ></button
            >
          </h2>
          {#if groupSelection.count}<span class="muted text-sm numeric"
              >{groupSelection.count.toLocaleString()} selected</span
            >{/if}
        </div>
        {#if expanded.has(group.key)}
          {@const pageSelection = selectionState(checked, group.pageEntries)}
          {@const groupRows = group.pageEntries
            .map((entry) => visibleRows.get(requestKey(entry.request)))
            .filter((request) => request !== undefined)}
          <div class="control-row mb-2">
            {#if selectable}<Checkbox
                id={`requests-page-${group.key}`}
                aria-label={`Select this page for ${group.name}`}
                checked={pageSelection.checked}
                indeterminate={pageSelection.indeterminate}
                disabled={clearing ||
                  groupRows.length !== group.pageEntries.length}
                onCheckedChange={(value) => select(group.pageEntries, value)}
              /><Label for={`requests-page-${group.key}`}
                >Select this page</Label
              >{/if}
            <span class="muted text-sm numeric"
              >{group.page * REQUEST_PAGE_SIZE + 1}–{Math.min(
                (group.page + 1) * REQUEST_PAGE_SIZE,
                group.entries.length,
              )} of {group.entries.length.toLocaleString()}</span
            >
            <Button
              variant="ghost"
              size="sm"
              aria-label={`Previous page for ${group.name}`}
              disabled={group.page === 0 || clearing}
              onclick={() => goToPage(group, group.page - 1)}>Previous</Button
            >
            <Button
              variant="ghost"
              size="sm"
              aria-label={`Next page for ${group.name}`}
              disabled={group.page + 1 >= group.pageCount || clearing}
              onclick={() => goToPage(group, group.page + 1)}>Next</Button
            >
          </div>
          {#if !groupRows.length}<p class="muted text-sm" role="status">
              {refreshing ? "Loading…" : "No requests on this page."}
            </p>{/if}
          {#if group.instanceId === null}
            {#each groupRows.filter((request) => request.kind === "host") as request (request.id)}<div
                class="list-row"
                data-selected={selected === request.id}
              >
                {#if selectable}<Checkbox
                    aria-label={`Select host ${request.clientIp}`}
                    checked={checked.has(requestKey(reference(request)))}
                    disabled={clearing}
                    onCheckedChange={(value) => selectRow(request, value)}
                  />{/if}
                <button
                  class="min-w-0 flex-1 text-left"
                  onclick={() => {
                    inspect(request);
                  }}
                  ><span class="block break-all font-mono"
                    >{request.clientIp}</span
                  ><span class="muted text-xs"
                    >{request.attempts} dropped {request.attempts === "1"
                      ? "packet"
                      : "packets"}, sampled{#if request.names[0]}{separator}{request
                        .names[0].name}{/if}</span
                  ></button
                ><Button
                  variant="ghost"
                  size="sm"
                  disabled={reviewing === request.clientIp}
                  onclick={() =>
                    review(
                      request.clientIp,
                      request.state === "needs-review" ? "dismiss" : "restore",
                    )}
                  >{request.state === "needs-review"
                    ? "Dismiss"
                    : "Restore"}</Button
                ><Button
                  variant="outline"
                  size="sm"
                  onclick={() => register(request.clientIp)}>Register</Button
                >
              </div>{/each}
          {:else}
            {#each groupRows.filter((request): request is RuleRequest => request.kind !== "host") as request (request.id)}{@const sampled =
                request.kind === "dns"
                  ? `${request.attempts} denied DNS ${request.attempts === "1" ? "lookup" : "lookups"}`
                  : `${request.attempts} blocked ${request.attempts === "1" ? "packet" : "packets"}, sampled`}
              {@const destination =
                request.kind === "dns" ? request.question : request.peerIp}
              {@const service =
                request.kind === "dns"
                  ? request.queryType
                  : serviceLabel(request.protocol, request.port)}
              <div class="list-row" data-selected={selected === request.id}>
                {#if selectable}<Checkbox
                    aria-label={`Select ${destination} ${service}`}
                    checked={checked.has(requestKey(reference(request)))}
                    disabled={clearing}
                    onCheckedChange={(value) => selectRow(request, value)}
                  />{/if}
                <button
                  class="min-w-0 flex-1 text-left"
                  onclick={() => {
                    inspect(request);
                  }}
                  ><span class="block wrap-anywhere"
                    ><DottedName
                      value={destination}
                    />{#if request.kind === "dns" && request.question === "."}<span
                        class="muted font-sans text-xs">{rootLabel}</span
                      >{/if}</span
                  ><span class="rule-label muted text-xs"
                    ><DirectionIcon
                      direction={request.kind === "dns"
                        ? "outgoing"
                        : request.direction}
                    /><span>{service}</span><span
                      class="inline-flex items-center gap-1"
                      title={sampled}
                      ><Ban
                        size={13}
                        class="text-destructive"
                        aria-hidden="true"
                      /><span aria-hidden="true">{request.attempts}</span><span
                        class="sr-only">{sampled}</span
                      ></span
                    ></span
                  ></button
                ><RuleDecision
                  state="waiting"
                  scope={`${destination} ${service}`}
                  description="Waiting for review"
                  onallow={() => decide(request, "allow")}
                  onblock={() => decide(request, "block")}
                />
              </div>{/each}{/if}{/if}
      </section>{/each}
    {#if !groups.length}<div class="empty-state">
        {ready && !refreshing ? "No requests in this view." : "Loading…"}
      </div>{/if}
  </section>
  <InspectorPanel label="Request inspector" bind:open={inspectorOpen}>
    {#if focused?.kind === "host"}<h2 class="section-title mb-4">
        Unregistered host
      </h2>
      <p class="break-all font-mono">{focused.clientIp}</p>
      <p class="field-help mt-2">
        No instance covers this address, so its traffic is dropped. Register it
        to apply your rules; its later denials become ordinary requests.
      </p>
      <div class="mt-4">
        <span class="muted text-xs">Recent destinations</span>
        {#if focused.destinations.length}<ul class="space-y-1">
            {#each focused.destinations as destination (destination.address)}<li
              >
                <span class="break-all font-mono">{destination.address}</span
                ><span class="muted text-xs"
                  >{separator}<Time value={destination.at} /></span
                >
              </li>{/each}
          </ul>{:else}<p class="muted">None recorded.</p>{/if}
      </div>
      <div class="mt-4">
        <span class="muted text-xs">Names it looked up</span>
        {#if focused.names.length}<ul class="space-y-1">
            {#each focused.names as name (name.name)}<li>
                <span class="wrap-anywhere"
                  ><DottedName value={name.name} /></span
                ><span class="muted text-xs"
                  >{separator}<Time value={name.at} /></span
                >
              </li>{/each}
          </ul>{:else}<p class="muted">None seen by Suricata.</p>{/if}
      </div>
      <div class="mt-4 space-y-3">
        <div>
          <span class="muted text-xs">First observed</span>
          <p><Time value={focused.firstAt} /></p>
        </div>
        <div>
          <span class="muted text-xs">Last observed</span>
          <p><Time value={focused.lastAt} /></p>
        </div>
        <div class="control-row">
          <Button
            onclick={() =>
              focused.kind === "host" && register(focused.clientIp)}
            >Register</Button
          ><Button
            variant="outline"
            disabled={reviewing === focused.clientIp}
            onclick={() =>
              focused.kind === "host" &&
              review(
                focused.clientIp,
                focused.state === "needs-review" ? "dismiss" : "restore",
              )}
            >{focused.state === "needs-review" ? "Dismiss" : "Restore"}</Button
          >
        </div>
      </div>{:else if focused}<h2 class="section-title mb-4">
        {focused.kind === "dns" ? "Denied DNS lookup" : "Blocked attempt"}
      </h2>
      <p class="break-all font-mono">
        {focused.kind === "dns"
          ? focused.question
          : focused.peerIp}{#if focused.kind === "dns" && focused.question === "."}<span
            class="muted font-sans text-sm">{rootLabel}</span
          >{/if}
      </p>
      {#if focused.kind === "dns"}
        <div class="mt-4">
          <span class="muted text-xs">Query type</span>
          <p>{focused.queryType}</p>
        </div>
        {#if focused.question === "."}<p class="field-help mt-2">
            Only a rule with Any as its peer can allow this.
          </p>{/if}
      {:else}
        <div class="mt-4">
          <span class="muted text-xs">Names seen at this address</span>
          {#if namesError}<p class="field-error" role="alert">
              {namesError}
            </p>{:else if names === null}<p class="muted">
              Loading…
            </p>{:else if names.length}<ul class="space-y-1">
              {#each names as name (name.hostname)}<li>
                  <span class="block wrap-anywhere"
                    ><DottedName value={name.hostname} /></span
                  ><span class="muted text-xs"
                    >{sourceLabels[name.source]}{separator}<Time
                      value={name.lastSeenAt}
                    /></span
                  >
                </li>{/each}
            </ul>
            {#each refusing as { rule, name, reason } (rule.id)}<div
                class="mt-3 space-y-2"
              >
                <p class="field-help">
                  {refusalText(rule, name, reason)}
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  onclick={() =>
                    focused.kind === "connection" &&
                    allowThrough(rule, focused.peerIp)}
                  >Allow through {"value" in rule.peer
                    ? rule.peer.value
                    : ruleName(rule)}</Button
                >
              </div>{/each}{:else}<p class="muted">
              No names seen for this address from this instance.
            </p>{/if}
        </div>
      {/if}
      <div class="mt-4">
        <span class="muted text-xs">Recent clients</span>
        <ul class="space-y-2">
          {#each focused.clients as client (client.address)}<li
              class="flex flex-wrap items-center gap-2"
            >
              <span class="break-all font-mono">{client.address}</span><span
                class="muted text-xs"><Time value={client.at} /></span
              >{#if !ownAddress(focused, client.address)}<Button
                  variant="outline"
                  size="sm"
                  onclick={() => decide(focused, "allow", client.address)}
                  >Allow for this address</Button
                >{/if}
            </li>{/each}
        </ul>
      </div>
      <div class="mt-4 space-y-3">
        <div>
          <span class="muted text-xs">First observed</span>
          <p><Time value={focused.firstAt} /></p>
        </div>
        <div>
          <span class="muted text-xs">Last observed</span>
          <p><Time value={focused.lastAt} /></p>
        </div>
        <Badge variant="outline">{stateLabels[focused.state]}</Badge>
      </div>{:else}<p class="muted">Select a request.</p>{/if}
  </InspectorPanel>
</div>
<Dialog.Root bind:open={clearOpen}>
  <Dialog.Content>
    <Dialog.Header>
      <Dialog.Title
        >Clear {selection.length.toLocaleString()}
        {selection.length === 1 ? "request" : "requests"}?</Dialog.Title
      >
      <Dialog.Description
        >Traffic stays blocked, and later attempts can create new requests.</Dialog.Description
      >
    </Dialog.Header>
    {#if clearError}<p class="field-error" role="alert">{clearError}</p>{/if}
    <Dialog.Footer>
      <Button
        variant="ghost"
        disabled={clearing}
        onclick={() => {
          clearOpen = false;
        }}>Cancel</Button
      >
      <Button
        variant="destructive"
        disabled={clearing || !selection.length}
        onclick={clearSelected}
        >{clearing ? "Clearing…" : "Clear selected"}</Button
      >
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>

<Dialog.Root
  open={registering !== null}
  onOpenChange={(value) => {
    if (!value && !registerSaving) registering = null;
  }}
  ><Dialog.Content
    ><Dialog.Header
      ><Dialog.Title>Register host</Dialog.Title><Dialog.Description
        >Add the address to an instance so your rules apply to it. A network
        covers every host in it.</Dialog.Description
      ></Dialog.Header
    >
    <form
      class="space-y-4"
      onsubmit={(event) => {
        event.preventDefault();
        void saveRegistration();
      }}
    >
      <div class="field-group">
        <Label for="register-target">Instance</Label><Choice
          fullWidth
          id="register-target"
          label="Instance"
          bind:value={registerTarget}
          options={[
            { value: "new", label: "New instance" },
            ...model.instances.map((instance) => ({
              value: instance.id,
              label: `Add to ${instance.name}`,
            })),
          ]}
        />
      </div>
      {#if registerTarget === "new"}<div class="field-group">
          <Label for="register-name">Name</Label><Input
            id="register-name"
            bind:value={registerName}
            required
            maxlength={128}
            disabled={registerSaving}
          />
        </div>{/if}
      <div class="field-group">
        <Label for="register-address">Address or network</Label><Input
          id="register-address"
          bind:value={registerAddress}
          required
          disabled={registerSaving}
        />
      </div>
      {#if promoted.length && registerTarget === "new"}<p class="field-help">
          {promoted.length}
          {promoted.length === 1 ? "rule" : "rules"} for exactly this address will
          move to the instance.
        </p>{:else if promoted.length}<p class="field-help">
          {promoted.length}
          {promoted.length === 1 ? "rule is" : "rules are"} written for exactly this
          address. Remove {promoted.length === 1 ? "it" : "them"} or register the
          address as its own instance.
        </p>{/if}
      {#if registerError}<p class="field-error" role="alert">
          {registerError}
        </p>{/if}
      <Dialog.Footer
        ><Button
          type="button"
          variant="ghost"
          disabled={registerSaving}
          onclick={() => (registering = null)}>Cancel</Button
        ><Button type="submit" disabled={registerSaving}>Register</Button
        ></Dialog.Footer
      >
    </form></Dialog.Content
  ></Dialog.Root
>
<RuleEditor
  bind:open
  rule={editing}
  {amend}
  {scope}
  {peerChoices}
  {suggestionsComplete}
  {peerAddress}
  localNetworks={model.localNetworks}
  instances={model.instances}
  ruleSets={model.ruleSets}
  rules={model.rules}
  revision={model.status.desiredRevision}
  onSaved={() => refresh()}
/>
