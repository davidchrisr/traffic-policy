<script lang="ts">
  import { onMount, untrack } from "svelte";
  import {
    ArrowDown,
    ArrowUp,
    ChevronRight,
    ChevronDown,
    RefreshCw,
  } from "@lucide/svelte";
  import type { PageProps } from "./$types";
  import type { Rule } from "@traffic-policy/contracts";
  import { api, displayTrafficBytes } from "#lib/client.ts";
  import {
    groupBlocked,
    groupDestinations,
    groupNames,
    monitorGroups,
    trafficTotal,
    trafficTotals,
  } from "#lib/monitor-groups.ts";
  import {
    isCatchAll,
    ruleState,
    scopeKey,
    serviceLabel,
    subjectPath,
  } from "@traffic-policy/core";
  import {
    decideLookup,
    builtInLock,
    decideService,
    inspectorBuiltIns,
    inspectorRules,
    lookupDecisionDescription,
    policyTree,
    rowDescription,
    reviewKey,
    reviewKeys,
    ruleTitle,
    type ServiceDecision,
  } from "#lib/rule-state.ts";
  import Time from "#lib/components/Time.svelte";
  import { currentTime } from "#lib/clock.ts";
  import {
    formatFullInstant,
    formatInstantInSentence,
  } from "#lib/format-time.ts";
  import RuleDecision from "#lib/components/RuleDecision.svelte";
  import RuleLabel from "#lib/components/RuleLabel.svelte";
  import DirectionIcon from "#lib/components/DirectionIcon.svelte";
  import BuiltInValue from "#lib/components/BuiltInValue.svelte";
  import DottedName from "#lib/components/DottedName.svelte";
  import { MonitorView } from "#lib/monitor-view.ts";
  import {
    monitorSnapshotSchema,
    rulesSnapshotSchema,
    type MonitorService,
  } from "@traffic-policy/contracts/dashboard";
  import { Badge } from "#lib/components/ui/badge/index.ts";
  import { Button } from "#lib/components/ui/button/index.ts";
  import { Input } from "#lib/components/ui/input/index.ts";
  import TrafficPeriodPicker from "#lib/components/TrafficPeriodPicker.svelte";
  import { TRAFFIC_PERIOD_COOKIE, periodCookie } from "#lib/traffic-period.ts";
  import TrafficChart from "#lib/components/TrafficChart.svelte";
  import TrafficMeasure from "#lib/components/TrafficMeasure.svelte";
  import RuleEditor from "#lib/components/RuleEditor.svelte";
  import type { RuleDraft } from "@traffic-policy/contracts/dashboard";
  import StatusLine from "#lib/components/StatusLine.svelte";
  import InspectorPanel from "#lib/components/InspectorPanel.svelte";

  let { data }: PageProps = $props();

  const controller = new MonitorView(
    untrack(() => data.snapshot),
    async (query, signal) =>
      monitorSnapshotSchema.parse(
        await api(`monitor?${query}`, "GET", undefined, signal),
      ),
    undefined,
    untrack(() => data.period),
  );

  let view = $state.raw(untrack(() => controller.snapshot));

  let search = $state(""),
    expanded = $state<string[]>(
      untrack(() => data.snapshot.instances.map((instance) => instance.id)),
    ),
    expandedPeers = $state<string[]>([]),
    editorOpen = $state(false),
    inspectorOpen = $state(false),
    scope = $state<Partial<RuleDraft> | null>(null),
    editing = $state<Rule | null>(null),
    revision = $state(untrack(() => data.snapshot.status.desiredRevision));

  const model = $derived(view.model),
    policy = $derived(view.rosterPolicy),
    roster = $derived(view.roster),
    // Services with traffic come first and always carry bytes, so a cut listing that ends in a
    // service with zero totals left out only services with dropped packets.
    deniedTruncated = $derived(
      view.servicesTruncated &&
        roster.at(-1)?.sentBytes === "0" &&
        roster.at(-1)?.receivedBytes === "0",
    ),
    listingTruncated = $derived(view.servicesTruncated && !deniedTruncated),
    error = $derived(view.error),
    refreshing = $derived(view.busy),
    hasMeasurements = $derived(view.hasMeasurements),
    hasRoster = $derived(view.hasRoster);

  const selected = $derived(
    view.scope.kind === "service" ? view.scope.key : null,
  );

  const selectedPeer = $derived(
    view.scope.kind === "destination" ? view.scope.key : null,
  );

  const selectedInstance = $derived(
    view.scope.kind === "all" ? null : view.scope.instanceId,
  );

  const serviceScope = $derived(
    view.scope.kind === "service" ? view.scope : null,
  );

  const dnsSelection = $derived(view.scope.kind === "dns");

  const nameScope = $derived.by(() => {
    const target = view.scope;

    if (target.kind === "dns") return { ...target, kind: target.target };

    return target.kind === "domain" || target.kind === "hostname"
      ? target
      : null;
  });

  const observedNames = $derived(view.names);

  const inspectorNames = $derived(
    model.names.filter(
      (name) =>
        name.instanceId === selectedInstance &&
        ((!serviceScope && !peerAddress) ||
          name.peerIp === (serviceScope?.peerIp ?? peerAddress)),
    ),
  );

  let expandedNames = $state<string[]>([]),
    collapsedAddresses = $state<string[]>([]);

  const searchQuery = $derived(search.trim().toLowerCase());

  let searchToggles = $state<string[]>([]);

  function isExpanded(key: string, ordinary: boolean, revealMatches: boolean) {
    const open = revealMatches || ordinary;

    return searchQuery && searchToggles.includes(key) ? !open : open;
  }

  function toggleSearch(key: string) {
    if (!searchQuery) return false;
    searchToggles = searchToggles.includes(key)
      ? searchToggles.filter((value) => value !== key)
      : [...searchToggles, key];

    return true;
  }

  const nameKey = (kind: string, instanceId: string, name: string) =>
    JSON.stringify([kind, instanceId, name]);

  function expandName(key: string) {
    if (toggleSearch(key)) return;
    expandedNames = expandedNames.includes(key)
      ? expandedNames.filter((value) => value !== key)
      : [...expandedNames, key];
  }

  const peerAddress = $derived(
    view.scope.kind === "destination" ? view.scope.peerIp : null,
  );

  // The server loads the remembered period, so a reload or a later visit opens with it.
  $effect(() => {
    document.cookie = `${TRAFFIC_PERIOD_COOKIE}=${periodCookie(view.period, view.since)}; Path=/monitor; Max-Age=31536000; SameSite=Lax`;
  });

  onMount(() => {
    const unsubscribe = controller.subscribe((next) => {
      view = next;
    });

    controller.start();

    return () => {
      unsubscribe();
      controller.dispose();
    };
  });

  const groups = $derived(
    monitorGroups(
      policy.instances,
      roster,
      observedNames,
      view.dnsDenials,
      searchQuery,
    ),
  );

  const lookupKey = (instanceId: string, question: string) =>
    JSON.stringify([instanceId, question]);

  const rosterLookups = $derived(view.dnsDenials);

  function lookupDecision(denial: (typeof rosterLookups)[number]) {
    return decideLookup(
      policy.rules,
      policy.instances,
      policy.ruleSets,
      denial.instanceId,
      denial.question,
      denial.review,
    );
  }

  // Roster decisions depend only on the roster and policy. Changing selection can reuse them.
  const lookupStates = $derived(
    new Map(
      rosterLookups.map((denial) => [
        lookupKey(denial.instanceId, denial.question),
        lookupDecision(denial),
      ]),
    ),
  );

  // A named scope can recover lookup evidence below the all-instance display limit.
  const lookupEvidence = $derived(
    nameScope && hasMeasurements && view.hasScopedDenials ? model : view,
  );

  const selectedLookups = $derived(
    nameScope && hasRoster
      ? lookupEvidence.dnsDenials.filter(
          (lookup) =>
            lookup.instanceId === nameScope.instanceId &&
            (nameScope.kind === "domain"
              ? (lookup.domain ?? lookup.question)
              : lookup.question) === nameScope.name,
        )
      : [],
  );

  const selectedLookupDecisions = $derived(
    selectedLookups.map((lookup) => {
      const known = lookupStates.get(
        lookupKey(lookup.instanceId, lookup.question),
      );

      return {
        lookup,
        decision: known === undefined ? lookupDecision(lookup) : known,
      };
    }),
  );

  // A row's state from its services and its denied lookups.
  function nameState(
    instanceId: string,
    decisions: (ServiceDecision | undefined)[],
    lookups: (typeof view.dnsDenials)[number][],
  ) {
    return rowDescription(
      decisions,
      lookups.map(
        (lookup) =>
          lookupStates.get(lookupKey(instanceId, lookup.question))?.state ??
          undefined,
      ),
    );
  }

  // A rule for a name; the DNS root has no name, so its rule matches any destination.
  const namePeer = (kind: "domain" | "hostname", name: string) =>
    name === "." ? undefined : { kind, value: name };

  const selectedName = $derived(
    policy.instances.find((instance) => instance.id === selectedInstance)?.name,
  );

  function expand(id: string) {
    if (toggleSearch(id)) return;
    expanded = expanded.includes(id)
      ? expanded.filter((value) => value !== id)
      : [...expanded, id];
  }

  function expandPeer(key: string) {
    if (toggleSearch(key)) return;
    expandedPeers = expandedPeers.includes(key)
      ? expandedPeers.filter((value) => value !== key)
      : [...expandedPeers, key];
  }

  function toggleAddresses(id: string, key: string) {
    if (toggleSearch(key)) return;
    collapsedAddresses = collapsedAddresses.includes(id)
      ? collapsedAddresses.filter((value) => value !== id)
      : [...collapsedAddresses, id];
  }

  // Kept in a mustache so formatting cannot move or drop the spaces around it.
  const separator = " · ";

  // The gateway's own addresses, which Monitor shows and rules name as the gateway.
  const gatewayAddresses = $derived(
    new Set(policy.status.gateway?.addresses ?? []),
  );

  const peerOf = (address?: string): RuleDraft["peer"] =>
    !address
      ? { kind: "any" }
      : gatewayAddresses.has(address)
        ? { kind: "gateway" }
        : { kind: "ip", value: address };

  async function create(
    action: "allow" | "block",
    instanceId: string,
    service?: (typeof data.snapshot.services)[number],
    peerIp?: string,
    namedPeer?: { kind: "domain" | "hostname"; value: string },
    direction: "outgoing" | "incoming" | "both" = "both",
  ) {
    const rules = rulesSnapshotSchema.parse(await api("rules"));
    revision = rules.revision;

    const selectedScope: Required<RuleDraft> = {
      action,
      subject: { kind: "instance", instanceId },
      direction: namedPeer ? "outgoing" : (service?.direction ?? direction),
      peer: namedPeer ?? peerOf(service?.peerIp ?? peerIp),
      protocol: service?.protocol ?? null,
      ports:
        service?.port === undefined || service.port === null
          ? null
          : [{ start: service.port, end: service.port }],
      icmpType: null,
      icmpCode: null,
      enabled: true,
      priority: "normal",
      notBefore: null,
      expiresAt: null,
      dnsDestinations: null,
      reason: "",
    };

    scope = selectedScope;
    editing =
      rules.rules.find((rule) => scopeKey(rule) === scopeKey(selectedScope)) ??
      null;

    if (editing) editing = { ...editing, action };
    editorOpen = true;
  }

  // List rows open the inspector; on narrow screens it appears as a sheet.
  function inspect(target: Parameters<typeof controller.select>[0]) {
    controller.select(target);
    inspectorOpen = true;
  }

  function inspectName(
    kind: "domain" | "hostname",
    instanceId: string,
    name: string,
    key: string,
  ) {
    controller.selectName({ kind, instanceId, name, key });
    inspectorOpen = true;
  }

  async function editRule(rule: Rule, action: "allow" | "block") {
    const rules = rulesSnapshotSchema.parse(await api("rules"));
    revision = rules.revision;
    scope = null;
    editing = {
      ...(rules.rules.find((value) => value.id === rule.id) ?? rule),
      action,
    };
    editorOpen = true;
  }

  // A destination rule follows its observed services' direction; mixed directions use both.
  function peerDirection(services: { direction: "outgoing" | "incoming" }[]) {
    const directions = new Set(services.map((service) => service.direction));

    return directions.size === 1 ? [...directions][0]! : "both";
  }

  const reviews = $derived(reviewKeys(view.reviews));

  function evaluateService(
    service: MonitorService,
    openReviews: Set<string>,
    name?: string,
  ) {
    return (
      decideService(
        policy.rules,
        policy.instances,
        policy.ruleSets,
        policy.localNetworks,
        openReviews,
        service,
        name,
        undefined,
        policy.status.gateway,
      ) ?? undefined
    );
  }

  const decisions = $derived(
    new Map(
      roster.map((service) => [service.key, evaluateService(service, reviews)]),
    ),
  );

  function serviceDecisions(services: { key: string }[]) {
    return services.map((service) => decisions.get(service.key));
  }

  // Decisions for name rows: their own IPs by name, and shared IPs, counted once, by their services
  // alone, since a name rule cannot single out one name's traffic on a shared IP.
  function hostDecisions(
    hosts: {
      name: string;
      peers: { services: MonitorService[] }[];
      sharedPeers: { key: string; services: MonitorService[] }[];
    }[],
    evaluate = (service: MonitorService, name?: string) =>
      name === undefined
        ? decisions.get(service.key)
        : evaluateService(service, reviews, name),
  ) {
    const shared = new Map(
      hosts.flatMap((host) =>
        host.sharedPeers.map((peer) => [peer.key, peer] as const),
      ),
    );

    return [
      ...hosts.flatMap((host) =>
        host.peers.flatMap((peer) =>
          peer.services.map((service) => evaluate(service, host.name)),
        ),
      ),
      ...[...shared.values()].flatMap((peer) =>
        peer.services.map((service) => evaluate(service)),
      ),
    ];
  }

  const selectedDestinations = $derived(groupDestinations(model.services));

  const selectedHosts = $derived.by(() => {
    if (!nameScope || !hasMeasurements) return [];

    const named = groupNames(selectedDestinations, model.names);

    return nameScope.kind === "domain"
      ? (named.domains.find((domain) => domain.name === nameScope.name)
          ?.hosts ?? [])
      : named.domains
          .flatMap((domain) => domain.hosts)
          .filter((host) => host.name === nameScope.name);
  });

  const selectionDecisions = $derived.by(() => {
    if (!selectedInstance || !hasMeasurements) return [];

    const openReviews = reviewKeys(model.reviews);

    function evaluateSelection(service: MonitorService, name?: string) {
      if (name === undefined && decisions.has(service.key)) {
        const key = reviewKey(service);

        if (openReviews.has(key) === reviews.has(key))
          return decisions.get(service.key);
      }

      return evaluateService(service, openReviews, name);
    }

    if (nameScope) return hostDecisions(selectedHosts, evaluateSelection);

    return model.services.map((service) => evaluateSelection(service));
  });

  const ruleRows = $derived(inspectorRules(selectionDecisions));

  const builtIns = $derived(inspectorBuiltIns(selectionDecisions));

  const summaryEvents = $derived(model.eventSummary?.events ?? []);

  const eventGroups = $derived(
    summaryEvents.filter((group) => group.type !== "blocked"),
  );

  const eventLabels = {
    traffic: "Traffic",
    metadata: "Protocol metadata",
    dns: "DNS",
    blocked: "Blocked",
  } as const;

  const blockedRule = (ruleId: string | null) =>
    policy.rules.find((rule) => rule.id === ruleId) ?? null;

  const packetCount = new Intl.NumberFormat();

  const blocked = $derived(
    model.eventSummary
      ? groupBlocked(model.eventSummary, view.scope.kind === "instance")
      : null,
  );
</script>

{#snippet sharedMarker()}<Badge
    variant="outline"
    class="ml-2 align-middle"
    title="Includes traffic of other names on a shared IP">Shared IP</Badge
  >{/snippet}

<!-- Under a name, a shared IP only references its row under IP addresses, which holds its services
     and actions. -->
{#snippet peerRows(
  peers: ((typeof selectedDestinations)[number] & { names?: string[] })[],
  instanceName: string,
  scale: bigint,
  revealMatches: boolean,
  shared = false,
)}
  {#each peers as peer (peer.key)}
    {@const peerOpen =
      !shared &&
      isExpanded(peer.key, expandedPeers.includes(peer.key), revealMatches)}
    <div
      class="list-row monitor-row monitor-destination"
      data-selected={!selected && selectedPeer === peer.key}
    >
      <Button
        variant="ghost"
        size="icon"
        class={shared ? "invisible" : undefined}
        disabled={shared}
        aria-label={`${peerOpen ? "Collapse" : "Expand"} destination ${peer.peerIp}`}
        aria-expanded={peerOpen}
        onclick={() => expandPeer(peer.key)}
        >{#if peerOpen}<ChevronDown size={16} />{:else}<ChevronRight
            size={16}
          />{/if}</Button
      >
      <button
        class="monitor-name"
        aria-label={`Inspect destination ${peer.peerIp} in ${instanceName}`}
        aria-pressed={!selected && selectedPeer === peer.key}
        onclick={() =>
          inspect({
            kind: "destination",
            instanceId: peer.instanceId,
            peerIp: peer.peerIp,
            key: peer.key,
          })}
        ><span class="block"
          >{#if gatewayAddresses.has(peer.peerIp)}<BuiltInValue
              kind="gateway"
            />
            <span class="muted text-xs">{peer.peerIp}</span
            >{:else}{peer.peerIp}{/if}{#if shared}{@render sharedMarker()}{/if}</span
        >{#if !shared && peer.names?.length}<span
            class="muted text-xs"
            title={peer.names.length > 2 ? peer.names.join(", ") : undefined}
            >{peer.names.slice(0, 2).join(", ")}{peer.names.length > 2
              ? ` +${peer.names.length - 2}`
              : ""}</span
          >{/if}</button
      >
      <div
        class="monitor-measure"
        title={listingTruncated
          ? "Totals for visible services"
          : "Destination traffic"}
      >
        <TrafficMeasure
          received={peer.receivedBytes}
          sent={peer.sentBytes}
          {scale}
        />
      </div>
      {#if shared}<div class="monitor-actions" aria-hidden="true">
          <span class="rule-decision invisible h-6 w-12"></span>
        </div>{:else}{@const peerState = rowDescription(
          serviceDecisions(peer.services),
          [],
        )}
        <div class="monitor-actions">
          <RuleDecision
            state={peerState.state}
            scope={`destination ${peer.peerIp}`}
            description={peerState.description}
            onallow={() =>
              create(
                "allow",
                peer.instanceId,
                undefined,
                peer.peerIp,
                undefined,
                peerDirection(peer.services),
              )}
            onblock={() =>
              create(
                "block",
                peer.instanceId,
                undefined,
                peer.peerIp,
                undefined,
                peerDirection(peer.services),
              )}
          />
        </div>{/if}
    </div>
    {#if !shared && peerOpen}
      {#each peer.services as service (service.key)}
        {@const serviceDecision = decisions.get(service.key)}
        {@const serviceState = rowDescription([serviceDecision], [])}
        {@const label = serviceLabel(service.protocol, service.port)}
        <div
          class="list-row monitor-row monitor-service"
          data-selected={selected === service.key}
        >
          <button
            class="monitor-name"
            aria-label={`Inspect service ${label} ${service.direction} for ${peer.peerIp}`}
            aria-pressed={selected === service.key}
            onclick={() => inspect({ kind: "service", ...service })}
            ><span class="rule-label"
              ><DirectionIcon direction={service.direction} /><span
                >{label}</span
              ></span
            ></button
          >
          <div class="monitor-measure">
            <TrafficMeasure
              received={service.receivedBytes}
              sent={service.sentBytes}
              {scale}
            />
          </div>
          <div class="monitor-actions">
            <RuleDecision
              state={serviceState.state}
              scope={`${peer.peerIp} ${label} ${service.direction}`}
              description={serviceState.description}
              locked={builtInLock(serviceDecision)}
              onallow={() => create("allow", peer.instanceId, service)}
              onblock={() => create("block", peer.instanceId, service)}
            />
          </div>
        </div>
      {/each}
    {/if}
  {/each}
{/snippet}

<svelte:head><title>Monitor · Traffic Policy</title></svelte:head>
<header class="page-header">
  <h1 class="page-title">Monitor</h1>
  <div class="header-actions">
    <StatusLine
      pending={policy.status.pending}
      lastError={policy.status.lastError as string | null}
      lastSeen={policy.status.lastSeen as string | null}
    />
    <TrafficPeriodPicker
      bind:value={() => view.period, (value) => controller.setPeriod(value)}
      bind:since={() => view.since, (value) => controller.setSince(value)}
    />
    <Button
      variant="ghost"
      size="icon"
      aria-label="Refresh traffic"
      disabled={refreshing}
      onclick={() => controller.refresh()}
      ><RefreshCw
        size={16}
        class={refreshing ? "animate-spin" : undefined}
      /></Button
    >
  </div>
</header>
<div class="split-view" aria-busy={refreshing}>
  <section class="page-content min-w-0">
    <div class="control-row mb-4">
      <Input
        aria-label="Search Monitor"
        placeholder="Search instances, destinations, or services"
        bind:value={search}
        oninput={() => (searchToggles = [])}
        class="min-w-0 flex-1"
      />
      {#if selected || selectedPeer || selectedInstance}<Button
          variant="outline"
          onclick={() => controller.select({ kind: "all" })}
          >Clear selection</Button
        >{/if}
    </div>
    {#if error}<p class="field-error mb-3" role="alert">
        {error}
        {#if hasMeasurements}
          {hasRoster && view.rosterStale
            ? "Displayed measurements, destinations, and policy have not been updated."
            : "Displayed measurements have not been updated."}
        {:else if hasRoster && view.rosterStale}
          Displayed destination and policy data may be out of date.
        {/if}
      </p>{/if}
    {#if hasRoster && listingTruncated}<p class="text-pending mb-3 text-xs">
        The first 1,000 services are shown. Instance, name, and destination sums
        cover visible services; selection totals and the timeline cover the
        complete selection.
      </p>{:else if hasRoster && deniedTruncated}<p
        class="text-pending mb-3 text-xs"
      >
        Some services with only dropped packets are not shown.
      </p>{/if}
    {#if hasRoster && view.dnsDenialsLimited}<p
        class="text-pending mb-3 text-xs"
      >
        Only the newest denied lookups are shown.
      </p>{/if}
    {#if hasRoster && view.namesTruncated}<p class="text-pending mb-3 text-xs">
        Name observations are limited for this period. Use a shorter period for
        complete name grouping. IP traffic totals are unchanged.
      </p>{/if}
    <!-- The scrollable list needs keyboard focus. -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div
      class="monitor-list"
      role="region"
      aria-label="Destinations"
      tabindex="0"
    >
      {#if !hasRoster}<p class="muted py-6 text-center" role="status">
          {error
            ? "Traffic is unavailable for this period."
            : "Loading traffic for this period…"}
        </p>{:else}
        {#each groups as group (group.id)}
          {@const revealMatches = !group.matchesInstance}
          {@const instanceOpen = isExpanded(
            group.id,
            expanded.includes(group.id),
            revealMatches,
          )}
          {@const named = group.named}
          {@const countId = `destinations-${group.id}`}
          {@const groupState = nameState(
            group.id,
            serviceDecisions(group.peers.flatMap((peer) => peer.services)),
            group.denials,
          )}
          <section class="mb-3" aria-label={group.name}>
            <div
              class="list-row monitor-row"
              data-selected={!selected &&
                !selectedPeer &&
                !nameScope &&
                selectedInstance === group.id}
            >
              <!-- An instance with no destinations keeps the column but has nothing to expand. -->
              <Button
                variant="ghost"
                size="icon"
                class={group.destinationCount ? undefined : "invisible"}
                disabled={!group.destinationCount}
                aria-label={`${instanceOpen ? "Collapse" : "Expand"} ${group.name}`}
                aria-expanded={instanceOpen}
                onclick={() => expand(group.id)}
                >{#if instanceOpen}<ChevronDown size={16} />{:else}<ChevronRight
                    size={16}
                  />{/if}</Button
              >
              <button
                class="monitor-name font-semibold"
                aria-label={`Inspect instance ${group.name}`}
                aria-describedby={countId}
                aria-pressed={!selected &&
                  !selectedPeer &&
                  !nameScope &&
                  selectedInstance === group.id}
                onclick={() =>
                  inspect({ kind: "instance", instanceId: group.id })}
                >{group.name}<span
                  id={countId}
                  class="muted ml-2 text-xs font-normal"
                  >{group.destinationCount.toLocaleString()}
                  {group.destinationCount === 1
                    ? "destination"
                    : "destinations"}{view.servicesTruncated ||
                  view.dnsDenialsLimited ||
                  view.namesTruncated
                    ? " shown"
                    : ""}</span
                ></button
              >
              <div
                class="monitor-measure"
                title={listingTruncated
                  ? "Totals for visible services"
                  : undefined}
              >
                <TrafficMeasure
                  received={group.receivedBytes}
                  sent={group.sentBytes}
                  scale={trafficTotal(group)}
                />
              </div>
              <div class="monitor-actions">
                <RuleDecision
                  state={groupState.state}
                  scope={`instance ${group.name}`}
                  description={groupState.description}
                  onallow={() => create("allow", group.id)}
                  onblock={() => create("block", group.id)}
                />
              </div>
            </div>
            {#if instanceOpen}
              {#each named.domains as domain (domain.name)}
                {@const domainKey = nameKey("domain", group.id, domain.name)}
                {@const domainTarget = `${domain.name === "." ? "DNS root domain" : `domain ${domain.name}`} in ${group.name}`}
                {@const domainOpen = isExpanded(
                  domainKey,
                  expandedNames.includes(domainKey),
                  revealMatches,
                )}
                <div
                  class="list-row monitor-row monitor-destination"
                  data-selected={nameScope?.key === domainKey}
                >
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`${domainOpen ? "Collapse" : "Expand"} ${domainTarget}`}
                    aria-expanded={domainOpen}
                    onclick={() => expandName(domainKey)}
                    >{#if domainOpen}<ChevronDown
                        size={16}
                      />{:else}<ChevronRight size={16} />{/if}</Button
                  >
                  {#snippet domainLabel()}<DottedName
                      value={domain.name}
                    />{#if domain.sharedPeers.length}{@render sharedMarker()}{/if}<span
                      class="block muted text-xs"
                      >{#if domain.name === "."}Rules apply to any destination
                        for this instance.{:else}{domain.hosts.length}
                        {domain.hosts.length === 1
                          ? "hostname"
                          : "hostnames"}{/if}</span
                    >{/snippet}
                  <button
                    class="monitor-name"
                    aria-label={`Inspect ${domainTarget}`}
                    aria-pressed={nameScope?.key === domainKey}
                    onclick={() =>
                      inspectName("domain", group.id, domain.name, domainKey)}
                    >{@render domainLabel()}</button
                  >
                  <div
                    class="monitor-measure"
                    title={listingTruncated
                      ? "Totals for visible services"
                      : undefined}
                  >
                    <TrafficMeasure
                      received={domain.receivedBytes}
                      sent={domain.sentBytes}
                      scale={trafficTotal(group)}
                    />
                  </div>
                  <div class="monitor-actions">
                    <RuleDecision
                      state="actions"
                      scope={domain.name === "."
                        ? `any destination for ${group.name}`
                        : domainTarget}
                      onallow={() =>
                        create(
                          "allow",
                          group.id,
                          undefined,
                          undefined,
                          namePeer("domain", domain.name),
                          "outgoing",
                        )}
                      onblock={() =>
                        create(
                          "block",
                          group.id,
                          undefined,
                          undefined,
                          namePeer("domain", domain.name),
                          "outgoing",
                        )}
                    />
                  </div>
                </div>
                {#if domainOpen}
                  <div class="pl-4">
                    {#each domain.hosts as host (host.name)}
                      {@const hostKey = nameKey(
                        "hostname",
                        group.id,
                        host.name,
                      )}
                      {@const hostState = nameState(
                        group.id,
                        hostDecisions([host]),
                        host.lookup ? [host.lookup] : [],
                      )}
                      {@const hostOpen = isExpanded(
                        hostKey,
                        expandedNames.includes(hostKey),
                        revealMatches && host.peers.length > 0,
                      )}
                      {@const hostTraffic =
                        host.peers.length + host.sharedPeers.length > 0}
                      {@const hostTarget = `${host.name === "." ? "DNS root lookup" : `hostname ${host.name}`} in ${group.name}`}
                      {@const lookupId = host.lookup
                        ? `lookup-${group.id}-${encodeURIComponent(host.name)}`
                        : undefined}
                      <div
                        class="list-row monitor-row monitor-destination"
                        data-selected={nameScope?.key === hostKey}
                      >
                        <Button
                          variant="ghost"
                          size="icon"
                          class={hostTraffic ? undefined : "invisible"}
                          disabled={!hostTraffic}
                          aria-label={`${hostOpen ? "Collapse" : "Expand"} ${hostTarget}`}
                          aria-expanded={hostOpen}
                          onclick={() => expandName(hostKey)}
                          >{#if hostOpen}<ChevronDown
                              size={16}
                            />{:else}<ChevronRight size={16} />{/if}</Button
                        >
                        {#snippet hostLabel()}<DottedName
                            value={host.name}
                          />{#if host.sharedPeers.length}{@render sharedMarker()}{/if}{#if host.name === "."}<span
                              class="muted text-xs"
                            >
                              DNS root</span
                            >{/if}{#if host.lookup}<span
                              id={lookupId}
                              class="block muted text-xs"
                              >{host.lookup.lookups.toLocaleString()} recorded {host
                                .lookup.lookups === 1
                                ? "denial"
                                : "denials"}{separator}<Time
                                value={host.lookup.lastAt}
                              /></span
                            >{/if}{/snippet}
                        <button
                          class="monitor-name"
                          aria-label={`Inspect ${hostTarget}`}
                          aria-pressed={nameScope?.key === hostKey}
                          aria-describedby={lookupId}
                          onclick={() =>
                            inspectName(
                              "hostname",
                              group.id,
                              host.name,
                              hostKey,
                            )}>{@render hostLabel()}</button
                        >
                        <div
                          class="monitor-measure"
                          title={listingTruncated
                            ? "Totals for visible services"
                            : undefined}
                        >
                          <TrafficMeasure
                            received={host.receivedBytes}
                            sent={host.sentBytes}
                            scale={trafficTotal(group)}
                          />
                        </div>
                        <div class="monitor-actions">
                          <RuleDecision
                            state={hostState.state}
                            scope={host.name === "."
                              ? `any destination for ${group.name}`
                              : hostTarget}
                            description={hostState.description}
                            onallow={() =>
                              create(
                                "allow",
                                group.id,
                                undefined,
                                undefined,
                                namePeer("hostname", host.name),
                                "outgoing",
                              )}
                            onblock={() =>
                              create(
                                "block",
                                group.id,
                                undefined,
                                undefined,
                                namePeer("hostname", host.name),
                                "outgoing",
                              )}
                          />
                        </div>
                      </div>
                      {#if hostTraffic && hostOpen}<div class="pl-4">
                          {@render peerRows(
                            host.peers,
                            group.name,
                            trafficTotal(group),
                            revealMatches,
                          )}
                          {@render peerRows(
                            host.sharedPeers,
                            group.name,
                            trafficTotal(group),
                            revealMatches,
                            true,
                          )}
                        </div>{/if}
                    {/each}
                  </div>
                {/if}
              {/each}
              {#if named.ungrouped.length}
                {@const addressesKey = nameKey("addresses", group.id, "")}
                {@const addressesOpen = isExpanded(
                  addressesKey,
                  !collapsedAddresses.includes(group.id),
                  revealMatches,
                )}
                {@const addresses = trafficTotals(named.ungrouped)}
                <div class="list-row monitor-row monitor-destination">
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`${addressesOpen ? "Collapse" : "Expand"} IP addresses in ${group.name}`}
                    aria-expanded={addressesOpen}
                    onclick={() => toggleAddresses(group.id, addressesKey)}
                    >{#if addressesOpen}<ChevronDown
                        size={16}
                      />{:else}<ChevronRight size={16} />{/if}</Button
                  >
                  <span class="monitor-name"
                    >IP addresses<span class="block muted text-xs"
                      >{named.ungrouped.length}
                      {named.ungrouped.length === 1
                        ? "address"
                        : "addresses"}</span
                    ></span
                  >
                  <div
                    class="monitor-measure"
                    title={listingTruncated
                      ? "Totals for visible services"
                      : undefined}
                  >
                    <TrafficMeasure
                      received={addresses.receivedBytes}
                      sent={addresses.sentBytes}
                      scale={trafficTotal(group)}
                    />
                  </div>
                  <!-- Holds the decision column so this row's traffic lines up with its neighbors'. -->
                  <div class="monitor-actions" aria-hidden="true">
                    <span class="rule-decision invisible h-6 w-12"></span>
                  </div>
                </div>
                {#if addressesOpen}<div class="pl-4">
                    {@render peerRows(
                      named.ungrouped,
                      group.name,
                      trafficTotal(group),
                      revealMatches,
                    )}
                  </div>{/if}
              {/if}
            {/if}
          </section>
        {/each}
        {#if !policy.instances.length}<div class="empty-state">
            Add an instance in Settings to start managing its permissions.
          </div>{:else if searchQuery && !groups.length}<p
            class="muted py-6 text-center"
          >
            No instances, destinations, or services match this search.
          </p>{/if}
      {/if}
    </div>
    <section class="monitor-timeline" aria-label="Selection traffic timeline">
      {#if dnsSelection}<p class="muted py-6 text-center text-xs" role="status">
          {hasRoster
            ? "No measured traffic for this destination."
            : error
              ? "Traffic is unavailable for this period."
              : "Loading traffic for this selection…"}
        </p>{:else}<div class="relative">
          <div
            class={hasMeasurements ? undefined : "invisible"}
            aria-hidden={!hasMeasurements}
          >
            <div class="mb-3 flex gap-8">
              <div>
                <div class="muted flex items-center gap-1 text-xs">
                  <ArrowDown size={14} />Received
                </div>
                <div class="metric-value mt-1 text-chart-1">
                  {displayTrafficBytes(model.receivedBytes)}
                </div>
              </div>
              <div>
                <div class="muted flex items-center gap-1 text-xs">
                  <ArrowUp size={14} />Sent
                </div>
                <div class="metric-value mt-1 text-chart-2">
                  {displayTrafficBytes(model.sentBytes)}
                </div>
              </div>
            </div>
            <TrafficChart
              timeline={model.timeline}
              from={model.from}
              to={model.to}
            />
          </div>
          {#if !hasMeasurements}<p
              role="status"
              class="absolute inset-0 flex items-center justify-center muted text-xs"
            >
              {error
                ? "Traffic is unavailable for this selection."
                : "Loading traffic for this selection…"}
            </p>{/if}
        </div>{/if}
    </section>
    {#if hasRoster && (view.unregistered.drops.length || view.unregistered.clientPackets !== "0" || view.unregistered.upstreamPackets !== "0")}<section
        class="mt-6"
        aria-labelledby="monitor-unregistered"
      >
        <h2 id="monitor-unregistered" class="section-title mb-2">
          Unregistered drops
        </h2>
        <p class="field-help mb-2">
          Connections with no instance on either end are dropped. {BigInt(
            view.unregistered.clientPackets,
          ).toLocaleString()} packets from client networks, which also appear in Requests
          for registration; {BigInt(
            view.unregistered.upstreamPackets,
          ).toLocaleString()} from upstream interfaces. Sampled drops are grouped
          by source, destination, and service{view.unregistered.samplesLimited
            ? ", from the newest 5,000 samples"
            : ""}.
        </p>
        {#each view.unregistered.drops as drop (`${drop.side}|${drop.clientIp}|${drop.peerIp}|${drop.protocol}|${drop.port}`)}<div
            class="list-row flex-wrap text-xs"
          >
            <span class="muted shrink-0"><Time value={drop.lastAt} /></span
            ><span class="min-w-0 flex-1 break-all font-mono"
              >{drop.clientIp} → {drop.peerIp}</span
            ><span class="muted shrink-0"
              >{[
                drop.gateway
                  ? ["Gateway", drop.gateway.services.join(" or ")]
                      .filter(Boolean)
                      .join(" ")
                  : null,
                serviceLabel(drop.protocol, drop.port),
                drop.side === "client" ? "Client interface" : "Upstream",
              ]
                .filter(Boolean)
                .join(separator)}</span
            >
            <p class="muted basis-full">
              {drop.samples.toLocaleString()}
              {drop.samples === 1 ? "sample" : "samples"} since
              <Time value={drop.firstAt} />{#if drop.request}{separator}<a
                  class="link-subtle"
                  href={`/requests?host=${encodeURIComponent(drop.clientIp)}`}
                  >Request</a
                >{/if}
            </p>
            {#if drop.side === "client" && drop.gateway?.services.includes("DNS")}<p
                class="muted basis-full break-words"
              >
                Lookups from this host in this span: {drop.names.length
                  ? drop.names.map(({ name }) => name).join(", ")
                  : "none seen by Suricata"}
              </p>{/if}
          </div>{/each}
        {#if view.unregistered.dropsTruncated}<p
            class="text-pending mt-2 text-xs"
          >
            Showing the 50 most recent groups. Choose a shorter period to see
            others.
          </p>{/if}
      </section>{/if}
  </section>
  <InspectorPanel label="Monitor inspector" bind:open={inspectorOpen}>
    {#if selectedInstance}
      <h2 class="section-title mb-4">
        {selected
          ? "Service"
          : nameScope?.kind === "domain"
            ? "Domain"
            : nameScope || selectedPeer
              ? "Destination"
              : "Instance"}
      </h2>
      <p class="font-semibold break-words">{selectedName}</p>
      {#if nameScope}<p class="mt-2 wrap-anywhere">
          {#if nameScope.name === "."}DNS root{:else}<DottedName
              value={nameScope.name}
            />{/if}
        </p>{/if}
      {#if serviceScope || peerAddress}<p
          class="mt-2 break-all font-mono text-sm"
        >
          {serviceScope ? serviceScope.peerIp : peerAddress}
        </p>{/if}
      {#if serviceScope}<p class="rule-label mt-2">
          <DirectionIcon direction={serviceScope.direction} /><span
            >{serviceLabel(serviceScope.protocol, serviceScope.port)}</span
          >
        </p>{/if}
      {#if nameScope && (dnsSelection || selectedLookups.length)}
        <h3 class="section-title mt-6 mb-2">Denied DNS lookups</h3>
        {#if !hasRoster}<p class="muted text-xs" role="status">
            {error
              ? "Lookup details are unavailable for this period."
              : "Loading lookup details…"}
          </p>{:else if selectedLookups.length}
          {#each selectedLookupDecisions as { lookup, decision } (lookup.question)}
            <div class="list-row inspector-event flex-wrap">
              {#if nameScope.kind === "domain" && nameScope.name !== "."}<span
                  class="basis-full wrap-anywhere"
                  ><DottedName value={lookup.question} /></span
                >{/if}
              <div class="min-w-0 flex-1">
                <p>
                  {lookup.lookups.toLocaleString()} recorded{separator}<Time
                    value={lookup.lastAt}
                  />
                </p>
                <p class="muted text-xs">
                  Latest recorded query type {lookup.queryType}
                </p>
                <p class="muted text-xs">
                  {view.rosterStale
                    ? "Last known decision"
                    : "Current decision"}{separator}{lookupDecisionDescription(
                    decision,
                  )}
                </p>
              </div>
            </div>
          {/each}
          {#if lookupEvidence.dnsDenialsLimited}<p
              class="text-pending mt-2 text-xs"
            >
              Only the newest denied lookups are shown.
            </p>{/if}
        {:else}<p class="muted text-xs">
            {lookupEvidence.dnsDenialsLimited
              ? "No denied lookups for this destination among those shown."
              : "No denied lookups recorded in this period."}
          </p>{/if}
      {/if}
      {#if hasMeasurements}<dl class="mt-4 flex gap-8">
          <div>
            <dt class="muted flex items-center gap-1 text-xs">
              <ArrowDown size={14} />Received
            </dt>
            <dd class="numeric">
              {displayTrafficBytes(model.receivedBytes)}
            </dd>
          </div>
          <div>
            <dt class="muted flex items-center gap-1 text-xs">
              <ArrowUp size={14} />Sent
            </dt>
            <dd class="numeric">{displayTrafficBytes(model.sentBytes)}</dd>
          </div>
        </dl>{:else if !dnsSelection}<p class="muted mt-4 text-xs">
          {error
            ? "Measurements are unavailable for this selection."
            : "Loading measurements…"}
        </p>{/if}
      {#if hasMeasurements}
        {@const domainSelected = nameScope?.kind === "domain"}
        <h3
          class="section-title mt-6 mb-2"
          title="Rules may have changed since traffic was recorded."
        >
          {domainSelected ? "Saved rules" : "Rules"}
        </h3>
        {#if domainSelected && model.servicesTruncated}<p
            class="text-pending mb-2 text-xs"
          >
            Partial list
          </p>{/if}
        {#each builtIns as row (`${row.direction}|${row.label}`)}
          <div class="list-row inspector-rule">
            <RuleDecision
              state="allow"
              scope={row.label}
              description="Allows this traffic"
              onallow={() => {}}
              onblock={() => {}}
              locked="Built into the gateway"
            />
            <span class="rule-label min-w-0"
              ><DirectionIcon direction={row.direction} /><span
                class="min-w-0 break-words"
                >{row.name}{separator}<BuiltInValue
                  kind="gateway"
                />{#each row.details as detail (detail)}{separator}{detail}{/each}</span
              ></span
            >
          </div>
        {/each}
        {#each ruleRows as row (row.rule.id)}
          {@const nameKind = domainSelected
            ? row.rule.peer.kind === "domain"
              ? "Domain"
              : row.rule.peer.kind === "hostname"
                ? "Hostname"
                : null
            : null}
          {@const action = row.rule.action === "allow" ? "Allow" : "Block"}
          {@const own =
            isCatchAll(row.rule) ||
            (row.rule.subject.kind === "instance" &&
              row.rule.subject.instanceId === selectedInstance)}
          <div class="list-row inspector-rule" data-dim={row.note !== null}>
            <RuleDecision
              state={ruleState(row.rule) !== "active"
                ? null
                : isCatchAll(row.rule)
                  ? "default"
                  : row.rule.action}
              scope={`${nameKind ? `${nameKind.toLowerCase()} ` : ""}rule ${ruleTitle(row.rule)}`}
              description={domainSelected
                ? row.note
                  ? `${action} rule. ${row.note}`
                  : `${action} rule`
                : (row.note ?? `${action}s this traffic`)}
              descriptionLabel={domainSelected ? "Saved" : undefined}
              onallow={() => editRule(row.rule, "allow")}
              onblock={() => editRule(row.rule, "block")}
              locked={isCatchAll(row.rule)
                ? "Applies when no rule matches. Set in Settings."
                : null}
            />
            <span class="min-w-0" title={row.note ?? undefined}
              ><RuleLabel
                rule={row.rule}
                peerPrefix={nameKind}
                dns={domainSelected ? null : row.dns}
                instances={own ? null : policy.instances}
                ruleSets={policy.ruleSets}
                path={own
                  ? null
                  : subjectPath(
                      row.rule.subject,
                      policyTree(
                        policy.instances,
                        policy.rules,
                        policy.ruleSets,
                      ),
                      policy.instances,
                    )}
              />{#if row.note}<span class="sr-only">{row.note}</span>{/if}</span
            >
          </div>
        {:else}{#if !builtIns.length}<p class="muted text-xs">
              No measured traffic in this period to evaluate.
            </p>{/if}{/each}
        <a class="link-subtle mt-2 inline-block text-xs" href="/rules"
          >All rules</a
        >
        {#if blocked?.rules.length || blocked?.instanceBlocked}
          <h3
            class="section-title mt-6 mb-2"
            title="Packet totals count every blocked packet. Destinations are sampled up to 10 packets per second for each rule."
          >
            Blocked
          </h3>
          {#each blocked?.rules ?? [] as entry (entry.key)}
            {@const rule = blockedRule(entry.ruleId)}
            <div class="list-row inspector-event">
              {#if rule}<span class="min-w-0 flex-1"
                  ><RuleLabel
                    {rule}
                    direction={entry.direction}
                  />{#if ruleState(rule) === "expired"}<span class="ml-1.5"
                      >· expired</span
                    >{/if}</span
                >{:else}<span class="rule-label min-w-0 flex-1"
                  >{#if entry.direction}<DirectionIcon
                      direction={entry.direction}
                    />{/if}<span class="min-w-0">Deleted rule</span></span
                >{/if}
              {#if entry.packets !== null}<span
                  class="numeric shrink-0 text-xs"
                  title={`Packets this rule blocked for ${selectedName ?? "this instance"} in this period, all destinations. Counting starts at the minute containing the period start, or the hour when the period starts more than a day ago.`}
                  >{packetCount.format(entry.packets)}
                  {entry.packets === 1n ? "packet" : "packets"}</span
                >{/if}
            </div>
            {#each entry.rows as group (`${group.direction}|${group.protocol}|${group.port}|${group.ruleId}`)}
              <div class="list-row inspector-event">
                <span class="min-w-0 flex-1 pl-6 font-mono text-sm"
                  >{serviceLabel(
                    group.protocol,
                    group.port,
                  )}{#if rule && rule.modifiedAt > group.lastAt}<span
                      class="muted font-sans"
                    >
                      · rule changed since</span
                    >{/if}</span
                >
                <span
                  class="muted shrink-0 text-xs"
                  title={model.eventSummary?.eventsLimited
                    ? `${group.count} sampled among the newest 5,000 events. Older samples are not counted.`
                    : model.eventSummary?.scannedFrom
                      ? `${group.count} sampled among the newest 100,000 events. Older events were not checked.`
                      : entry.incomplete
                        ? `${group.count} sampled. The rule blocked more packets than it sampled, so this destination may have more.`
                        : `${group.count} blocked packets, all sampled`}
                  >{group.count}{entry.incomplete ||
                  model.eventSummary?.eventsLimited ||
                  model.eventSummary?.scannedFrom
                    ? "+"
                    : ""} · <Time value={group.lastAt} /></span
                >
              </div>
            {:else}<p class="muted pl-6 text-xs">
                {blocked?.partial
                  ? "No sample rows in this summary"
                  : "No retained samples in this period"}
              </p>{/each}
          {/each}
          {#if blocked?.instanceBlocked && selectedInstance}<p
              class="text-pending mt-2 text-xs"
            >
              This instance blocked packets in this period. Matching samples may
              be outside the checked events.
            </p>
            <Button
              class="mt-2"
              variant="outline"
              size="sm"
              onclick={() =>
                controller.select({
                  kind: "instance",
                  instanceId: selectedInstance,
                })}>Inspect instance</Button
            >{/if}
        {/if}
        <h3 class="section-title mt-6 mb-2">Observed names</h3>
        {#each inspectorNames as name (`${name.instanceId}|${name.peerIp}|${name.hostname}`)}
          <div class="list-row inspector-event">
            <span class="min-w-0 flex-1 wrap-anywhere"
              ><DottedName value={name.hostname} /></span
            >
            <span class="muted shrink-0 text-xs" title={name.peerIp}
              >{name.source.toUpperCase()}{name.protocol === null
                ? ""
                : ` · ${serviceLabel(name.protocol, name.port)}`} · <Time
                value={name.observedAt}
              /></span
            >
          </div>
        {:else}<p class="muted text-xs">
            No HTTP or TLS names observed.
          </p>{/each}
        <h3 class="section-title mt-6 mb-2">Events</h3>
        {#each eventGroups as group (`${group.type}|${group.direction}|${group.protocol}|${group.port}`)}
          {@const service = serviceLabel(group.protocol, group.port)}
          <div class="list-row inspector-event">
            <span class="rule-label min-w-0 flex-1"
              >{#if group.direction}<DirectionIcon
                  direction={group.direction}
                />{/if}{#if service}<span class="font-mono text-sm"
                  >{service}</span
                >{/if}<span>{eventLabels[group.type]}</span></span
            >
            <span class="muted shrink-0 text-xs"
              >{group.count} · <Time value={group.lastAt} /></span
            >
          </div>
        {:else}<p class="muted text-xs">
            {model.eventSummary?.scannedFrom
              ? "No events among the newest 100,000 in this period."
              : "No events retained in this period."}
          </p>{/each}
        {#if model.eventSummary?.scannedFrom}<p
            class="text-pending mt-2 text-xs"
          >
            Checked the newest 100,000 events in this period; the oldest is from <time
              datetime={model.eventSummary.scannedFrom}
              title={formatFullInstant(model.eventSummary.scannedFrom)}
              >{formatInstantInSentence(
                model.eventSummary.scannedFrom,
                currentTime(),
              )}</time
            >. Older events were not checked.
          </p>{/if}
        {#if view.scannedAt !== null}<p class="muted mt-2 text-xs">
            Scanned the whole period {formatInstantInSentence(
              new Date(view.scannedAt).toISOString(),
              currentTime(),
            )}. Rescan to include newer events.
          </p>{/if}
        {#if model.eventSummary?.scannedFrom || view.scannedAt !== null || view.scanning}<Button
            class="mt-2"
            variant="outline"
            size="sm"
            disabled={view.scanning}
            onclick={() => controller.scanWholePeriod()}
            >{view.scanning
              ? "Scanning…"
              : view.scannedAt !== null
                ? "Rescan"
                : "Scan whole period"}</Button
          >{/if}
        {#if view.scanError}<p class="field-error mt-2" role="alert">
            {view.scanError}
          </p>{/if}
        {#if model.eventSummary?.eventsLimited}<p
            class="text-pending mt-2 text-xs"
          >
            Counts cover the newest 5,000 events in this period. Use a shorter
            period for complete counts.
          </p>{/if}
        {#if model.eventSummary?.eventsTruncated}<p
            class="text-pending mt-2 text-xs"
          >
            Showing the 100 most recent groups. Narrow the selection for more.
          </p>{/if}
      {/if}
      {#if hasMeasurements && hasRoster && (selected || selectedPeer) && !model.services.length}<p
          class="muted mt-3 text-xs"
        >
          The selected scope has no measured services in this period.
        </p>{/if}
    {:else}<p class="muted">Select an item.</p>{/if}
  </InspectorPanel>
</div>
<RuleEditor
  bind:open={editorOpen}
  rule={editing}
  {scope}
  instances={policy.instances}
  ruleSets={policy.ruleSets}
  rules={policy.rules}
  {revision}
  onSaved={async () => {
    await controller.refresh();
    revision = controller.snapshot.rosterPolicy.status.desiredRevision;
  }}
/>
