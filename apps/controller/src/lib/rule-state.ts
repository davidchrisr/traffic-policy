import {
  ScopeTree,
  type Instance,
  type Rule,
  type RuleSet,
  type ScopeEntry,
} from "@traffic-policy/contracts";
import type {
  GatewayEndpoint,
  MonitorSnapshot,
} from "@traffic-policy/contracts/dashboard";
import {
  compareRules,
  decideDns,
  decideTraffic,
  entryContext,
  isCatchAll,
  reachablePaths,
  ruleScopeLabel,
  scopeTree,
  serviceLabel,
  type ObservedTraffic,
  type TrafficDecision,
} from "@traffic-policy/core";

// One scope tree per rule list and its rule sets, shared by every service decided against it.
const trees = new WeakMap<Rule[], { ruleSets: RuleSet[]; tree: ScopeTree }>();

export function policyTree(
  instances: Instance[],
  rules: Rule[],
  ruleSets: RuleSet[],
): ScopeTree {
  let cached = trees.get(rules);

  if (cached?.ruleSets !== ruleSets) {
    cached = { ruleSets, tree: scopeTree({ instances, rules, ruleSets }) };
    trees.set(rules, cached);
  }

  return cached.tree;
}

// One entry for each scope path of each instance that some address has, by family, from its own
// addresses and the address rules inside it; its own addresses come first, so the first entry
// gives the main decision. Addresses on one path are decided alike, so a service is decided once
// per path.
const instancePaths = new WeakMap<
  ScopeTree,
  Map<string, Record<4 | 6, ScopeEntry[]>>
>();

function pathsOf(tree: ScopeTree, instanceId: string): ScopeEntry[][] {
  let index = instancePaths.get(tree);

  if (!index) {
    index = reachablePaths(tree);

    for (const paths of index.values())
      for (const family of [4, 6] as const)
        paths[family].sort(
          (left, right) => Number(!left.instanceId) - Number(!right.instanceId),
        );

    instancePaths.set(tree, index);
  }

  const paths = index.get(instanceId);

  return paths ? [paths[4], paths[6]] : [[], []];
}

// A row's current decision: "allow" and "block" when a rule of the user's decides it, "default"
// when only the Settings catch-all does, "waiting" while that catch-all blocks it and a review is
// open, and "varies" when parts of it are decided differently.
export type DecisionState =
  "allow" | "block" | "waiting" | "varies" | "default";

// Whether the Settings catch-all, not a rule of the user's, decides. Every direction has one, so
// a missing winner is the catch-all too.
const byDefault = (winner: Rule | null | undefined) =>
  !winner || isCatchAll(winner);

// What the pair shows for one rule's decision.
const ruleColor = (winner: Rule | null | undefined) =>
  byDefault(winner) ? "default" : winner!.action;

export interface ServiceDecision extends TrafficDecision {
  state: DecisionState;
  peerIp: string;
  // The name the service was evaluated for, if any.
  name: string | null;
  // Addresses of the instance, or address rules inside it, that the service is decided for
  // differently, with the hostname rules that decide there while DNS admits the peer.
  exceptions: { address: string; winner: Rule | null; dns: Rule[] }[];
  // The gateway accept that admits the service before any rule, if one does.
  builtIn: BuiltIn | null;
}

// A gateway accept and, when it admits only some of a service's packets, which ones; with the
// service it admits.
export interface BuiltIn {
  name: string;
  condition: string | null;
  direction: Service["direction"];
  service: string | null;
}

// A fixed service of the gateway: the addresses it is accepted for, null for any, and for DHCP the
// port its peer must send from.
export interface GatewayService {
  name: string;
  addresses: string[] | null;
  pair: number | null;
}

// The gateway's fixed services a protocol and port in one direction can be: its DNS gate, DHCP, the
// machine link with the controller, and its lookups to the upstream resolver. The gateway serves
// DHCP and may itself be a DHCP client, so each DHCP port is accepted from its pair in either
// direction. The machine link and the upstream lookups can share a port.
export function gatewayServices(
  endpoint: GatewayEndpoint,
  direction: Service["direction"],
  protocol: number | null,
  port: number | null,
): GatewayService[] {
  const udp = protocol === 17,
    tcp = protocol === 6;

  const pair = udp ? DHCP_PAIRS.get(port) : undefined;

  return [
    ...(direction === "outgoing" && (udp || tcp) && port === endpoint.dnsPort
      ? [{ name: "DNS", addresses: null, pair: null }]
      : []),
    ...(pair ? [{ name: "DHCP", addresses: null, pair }] : []),
    ...(tcp &&
    port ===
      (direction === "outgoing"
        ? endpoint.machinePort
        : endpoint.controllerPort)
      ? [
          {
            name: "controller link",
            addresses: endpoint.controllerAddresses,
            pair: null,
          },
        ]
      : []),
    ...(direction === "incoming" &&
    (udp || tcp) &&
    port === endpoint.upstreamDns.port
      ? [
          {
            name: "upstream DNS",
            addresses: [endpoint.upstreamDns.address],
            pair: null,
          },
        ]
      : []),
  ];
}

// The gateway's fixed accepts a service with the gateway can meet. DHCP is accepted only between
// the protocol's ports, which Monitor does not record, so it is always conditional. The machine
// link and lookups are accepted only for those addresses, so they cover a whole service only when
// the instance is nothing but those addresses. ICMPv6 neighbour discovery and MLD are accepted too,
// but Monitor records no ICMP types.
function builtInAccept(
  service: Service,
  endpoint: GatewayEndpoint,
  tree: ScopeTree,
  instances: Instance[],
): BuiltIn | null {
  const admitted = {
    direction: service.direction,
    service: serviceLabel(service.protocol, service.port),
  };

  const services = gatewayServices(
    endpoint,
    service.direction,
    service.protocol,
    service.port,
  );

  const open = services.find(({ addresses }) => !addresses);

  if (open)
    return {
      name: open.name,
      condition: open.pair ? `from port ${open.pair}` : null,
      ...admitted,
    };

  // Services accepted for some addresses combine theirs.
  const accepts = services.flatMap(({ name, addresses }) => {
    const inside = addresses!.filter((address) => {
      const entry = tree.find(address);

      return entry && ScopeTree.instanceOf(entry) === service.instanceId;
    });

    return inside.length ? [{ name, inside }] : [];
  });

  if (!accepts.length) return null;
  const inside = accepts.flatMap((accept) => accept.inside);
  const own = instances.find(({ id }) => id === service.instanceId);

  return {
    name: accepts.map((accept) => accept.name).join(" or "),
    condition: own?.addresses.every((address) => inside.includes(address))
      ? null
      : `for ${inside.join(", ")}`,
    ...admitted,
  };
}

// Each DHCP and DHCPv6 port, with the port its peer must send from. Monitor ports can be null.
const DHCP_PAIRS = new Map<number | null, number>([
  [67, 68],
  [68, 67],
  [547, 546],
  [546, 547],
]);

type Service = ObservedTraffic & { instanceId: string };

export const reviewKey = (service: Service) =>
  JSON.stringify([
    service.instanceId,
    service.direction,
    service.peerIp,
    service.protocol,
    service.port,
  ]);

export function reviewKeys(reviews: MonitorSnapshot["reviews"]): Set<string> {
  return new Set(reviews.map(reviewKey));
}

// Current desired policy for one observed service. A row waits for review only while the
// Settings catch-all blocks it and a review request is open; outcomes that depend on DNS or differ between
// the instance's scope paths in the peer's family vary. With the gateway's endpoint, a service with the gateway
// is decided as the gateway's own: by Gateway peer rules, or by an accept that precedes them.
export function decideService(
  rules: Rule[],
  instances: Instance[],
  ruleSets: RuleSet[],
  localNetworks: string[],
  reviews: Set<string>,
  service: Service,
  name?: string,
  now = Date.now(),
  endpoint: GatewayEndpoint | null = null,
): ServiceDecision | null {
  const tree = policyTree(instances, rules, ruleSets);
  const [v4, v6] = pathsOf(tree, service.instanceId);
  const [primary, ...others] = service.peerIp.includes(":") ? v6 : v4;

  if (!primary) return null;
  let builtIn: BuiltIn | null = null;

  if (endpoint?.addresses.includes(service.peerIp)) {
    builtIn = builtInAccept(service, endpoint, tree, instances);

    if (builtIn && !builtIn.condition)
      return {
        winner: null,
        dns: [],
        equal: [],
        refused: [],
        state: "allow",
        peerIp: service.peerIp,
        name: name ?? null,
        exceptions: [],
        builtIn,
      };

    service = { ...service, gateway: true };
  }

  const decision = decideTraffic(
    rules,
    entryContext(tree, primary),
    service,
    localNetworks,
    now,
    name,
  );

  const action = (winner: Rule | null) => winner?.action ?? "block";

  // Paths differ when they would show different decisions: another action, or a rule of the
  // user's on one and the catch-all on the other.
  const sameDecision = (left: Rule | null, right: Rule | null) =>
    action(left) === action(right) && byDefault(left) === byDefault(right);

  const conditions = (rules: Rule[]) => rules.map((rule) => rule.id).join(",");

  const exceptions = others.flatMap((entry) => {
    const { winner, dns } = decideTraffic(
      rules,
      entryContext(tree, entry),
      service,
      localNetworks,
      now,
      name,
    );

    return sameDecision(winner, decision.winner) &&
      conditions(dns) === conditions(decision.dns)
      ? []
      : [{ address: entry.network, winner, dns }];
  });

  const varies = decision.dns.length > 0 || exceptions.length > 0;

  // A conditional accept matters only where rules, the catch-all included, would not allow the
  // service anyway.
  if (!varies && action(decision.winner) === "allow") builtIn = null;

  const state: DecisionState =
    builtIn || varies
      ? "varies"
      : byDefault(decision.winner) &&
          action(decision.winner) === "block" &&
          reviews.has(reviewKey(service))
        ? "waiting"
        : ruleColor(decision.winner);

  return {
    ...decision,
    state,
    peerIp: service.peerIp,
    name: name ?? null,
    exceptions,
    builtIn,
  };
}

// Current desired policy for the instance's lookups of `question`, decided once per scope path of
// the instance; paths that decide differently vary. Like a service, a lookup waits for review only
// while the Settings catch-all denies it and its DNS Request is open.
export function decideLookup(
  rules: Rule[],
  instances: Instance[],
  ruleSets: RuleSet[],
  instanceId: string,
  question: string,
  review: boolean,
  now = Date.now(),
) {
  const tree = policyTree(instances, rules, ruleSets);

  const paths = pathsOf(tree, instanceId)
    .flat()
    .map((entry) => decideDns(rules, entryContext(tree, entry), question, now));

  const allowed = paths[0]?.allowed;

  if (allowed === undefined) return null;

  if (paths.some((path) => path.allowed !== allowed))
    return { state: "varies" as const, allowed: null };

  const state = combineStates(
    paths.map(({ allowed, catchAll }) => {
      if (!catchAll) return allowed ? "allow" : "block";

      return !allowed && review ? "waiting" : "default";
    }),
  );

  return { state, allowed };
}

// Why each refused rule does not decide the decision's traffic.
export function refusalNotes(decision: ServiceDecision): string[] {
  return decision.refused.map(
    ({ rule, reason }) =>
      `${decision.name} resolves to ${decision.peerIp}, ${reason === "outside" ? "outside the rule's networks" : "which is not a public address"}, so ${ruleName(rule)} does not apply. Add the address to the rule's networks for it to apply.`,
  );
}

export function combineStates(
  states: (DecisionState | undefined)[],
): DecisionState | null {
  const known = states.filter((state) => state !== undefined);

  if (!known.length) return null;

  return known.every((state) => state === known[0]) ? known[0]! : "varies";
}

export function stateDescription(
  state: DecisionState | null,
  decision?: ServiceDecision | null,
): string {
  switch (state) {
    case null:
      return "No measured traffic";
    case "waiting":
      return withRefusals(
        "Blocked by the catch-all and waiting for review",
        decision,
      );
    case "default":
      return decision
        ? withRefusals(capitalize(outcome(decision.winner)), decision)
        : "Decided by the catch-all";
    case "varies": {
      if (!decision) return "Services have different current decisions";

      const ruled = decision.dns.length
        ? `Depends on DNS. ${decision.dns.map(dnsOutcome).join(" ")} Otherwise ${outcome(decision.winner)}`
        : capitalize(outcome(decision.winner));

      const exceptions = decision.exceptions.map(
        ({ address, winner, dns }) =>
          `${dns.length ? `${dns.map(dnsCondition).join(" or ")}, otherwise ${outcome(winner)}` : outcome(winner)} for ${address}`,
      );

      const text = `${ruled}${exceptions.length ? `, except ${exceptions.join(", ")}` : ""}.`;

      return decision.builtIn
        ? `${builtInText(decision.builtIn)}, otherwise ${uncapitalize(text)}`
        : text;
    }

    case "allow":
    case "block":
      return decision?.builtIn
        ? builtInText(decision.builtIn)
        : decision
          ? withRefusals(capitalize(outcome(decision.winner)), decision)
          : capitalize(state === "allow" ? "allowed" : "blocked");
  }
}

// A decision for services. A single service explains its own decision; services the catch-all
// alone decides say what it does when it does the same for all of them.
export function servicesDescription(
  state: DecisionState | null,
  decisions: (ServiceDecision | undefined)[],
): string {
  if (decisions.length === 1) return stateDescription(state, decisions[0]);

  const actions = new Set(
    decisions.map((decision) => decision?.winner?.action ?? "block"),
  );

  return state === "default" && actions.size === 1
    ? `${actions.has("allow") ? "Allowed" : "Blocked"} by the catch-all`
    : stateDescription(state);
}

// The state of a row with services and denied lookups, with its description: services explain
// themselves when they decide the whole row, and a part that varies alone explains itself. The
// catch-all may allow lookups while it blocks services, so a row it decides alone names no action.
export function rowDescription(
  decisions: (ServiceDecision | undefined)[],
  lookups: (DecisionState | undefined)[],
) {
  const services = combineStates(decisions.map((decision) => decision?.state));
  const lookupState = combineStates(lookups);

  const state = combineStates([
    services ?? undefined,
    lookupState ?? undefined,
  ]);

  const description = () => {
    if (!lookups.length) return servicesDescription(state, decisions);

    if (!decisions.length) return lookupDescription(state, lookups.length);

    if (state === "default") return stateDescription(state);

    if (state !== "varies") return servicesDescription(state, decisions);

    if (services === "varies" && lookupState !== "varies")
      return servicesDescription(services, decisions);

    if (lookupState === "varies" && services !== "varies")
      return lookupDescription(lookupState, lookups.length);

    return "Services and lookups are decided differently";
  };

  return { state, description: description() };
}

// Rules cannot change a service the gateway accepts before them, so its pair locks on Allow. A rule
// for a wider scope can change other traffic, so only a single service locks.
export const builtInLock = (decision: ServiceDecision | undefined) =>
  decision?.builtIn && decision.state === "allow"
    ? "Built into the gateway"
    : null;

// A decision for the lookups of one or more names: one name varies only across the instance's
// addresses.
export const lookupDescription = (
  state: DecisionState | null,
  names: number,
) =>
  state !== "varies"
    ? stateDescription(state)
    : names > 1
      ? "Lookups have different current decisions"
      : "Decided differently for some addresses of the instance";

export function lookupDecisionDescription(
  decision: ReturnType<typeof decideLookup> | undefined,
) {
  if (!decision) return "Decision unavailable";

  const { state, allowed } = decision;

  if (allowed === null) return lookupDescription("varies", 1);

  if (state === "default")
    return `${allowed ? "Allowed" : "Blocked"} by the catch-all`;

  if (state === "varies") return allowed ? "Allowed" : "Blocked";

  return lookupDescription(state, 1);
}

const builtInText = ({ name, condition }: BuiltIn) =>
  `Allowed ${condition ? `${condition} ` : ""}by the built-in ${name} rule`;

// The label is the plain text; the name and details frame the boxed Gateway on screen.
export interface InspectorBuiltIn {
  direction: BuiltIn["direction"];
  label: string;
  name: string;
  details: string[];
}

// The gateway accepts that admit the selection's services before any rule, once each, labelled
// like rules: the accept, its peer, and the service.
export function inspectorBuiltIns(
  decisions: (ServiceDecision | null | undefined)[],
): InspectorBuiltIn[] {
  const rows = new Map<string, InspectorBuiltIn>();

  for (const decision of decisions) {
    if (!decision?.builtIn) continue;
    const { name, condition, direction, service } = decision.builtIn;
    const details = [service, condition].filter((detail) => detail !== null);
    const label = [capitalize(name), "Gateway", ...details].join(" · ");

    rows.set(`${direction}|${label}`, {
      direction,
      label,
      name: capitalize(name),
      details,
    });
  }

  return [...rows.values()];
}

function withRefusals(text: string, decision?: ServiceDecision | null) {
  const notes = decision ? refusalNotes(decision) : [];

  return notes.length ? `${text}. ${notes.join(" ")}` : text;
}

const capitalize = (value: string) =>
  `${value[0]!.toUpperCase()}${value.slice(1)}`;

const uncapitalize = (value: string) =>
  `${value[0]!.toLowerCase()}${value.slice(1)}`;

export const ruleName = (rule: Rule) =>
  isCatchAll(rule) ? "the catch-all" : ruleScopeLabel(rule);

export const ruleTitle = (rule: Rule) =>
  isCatchAll(rule) ? "Catch-all" : ruleScopeLabel(rule);

const outcome = (rule: Rule | null) =>
  rule
    ? `${rule.action === "allow" ? "allowed" : "blocked"} by ${ruleName(rule)}`
    : "blocked";

// The name a hostname or domain rule's DNS condition is about.
const dnsName = (rule: Rule) =>
  rule.peer.kind === "hostname" || rule.peer.kind === "domain"
    ? rule.peer.value
    : ruleScopeLabel(rule);

const dnsCondition = (rule: Rule) =>
  `${rule.action === "allow" ? "allowed" : "blocked"} while ${dnsName(rule)} resolves to this address`;

const dnsOutcome = (rule: Rule) => `${capitalize(dnsCondition(rule))}.`;

export interface InspectorRule {
  rule: Rule;
  // Set when a hostname or domain rule decides only while DNS admits the address.
  dns: string | null;
  // Set when an equally specific rule has no effect now.
  note: string | null;
}

// The current rules that decide the selection's services, followed by equally specific rules
// that have no effect now, in precedence order.
export function inspectorRules(
  decisions: (ServiceDecision | null | undefined)[],
): InspectorRule[] {
  const rows: Record<string, InspectorRule> = {};
  const decided = decisions.filter((decision) => decision?.winner);

  for (const decision of decided) {
    const winner = decision!.winner!;

    for (const rule of decision!.dns)
      rows[rule.id] = {
        rule,
        dns: `Applies only while ${dnsName(rule)} resolves to this address. Otherwise ${ruleName(winner)} decides.`,
        note: null,
      };

    rows[winner.id] ??= { rule: winner, dns: null, note: null };
  }

  // The rules that decide other paths of an instance, for the addresses they decide.
  for (const decision of decisions)
    for (const { address, winner, dns } of decision?.exceptions ?? []) {
      for (const rule of dns)
        rows[rule.id] ??= {
          rule,
          dns: `Applies for ${address} only while ${dnsName(rule)} resolves to this address. ${winner ? `Otherwise ${ruleName(winner)} decides.` : "Otherwise blocked."}`,
          note: null,
        };

      if (winner)
        rows[winner.id] ??= {
          rule: winner,
          dns: null,
          note: `Decides for ${address}.`,
        };
    }

  for (const decision of decided) {
    const winner = decision!.winner!;

    for (const rule of decision!.equal)
      rows[rule.id] ??= {
        rule,
        dns: null,
        note:
          rule.action !== winner.action
            ? "No effect. Block wins between otherwise equal rules."
            : winner.expiresAt && !rule.expiresAt
              ? "Same scope. Takes over when the temporary rule expires."
              : "Same scope as the rule that decides this traffic.",
      };
  }

  for (const decision of decisions)
    for (const { rule, reason } of decision?.refused ?? [])
      rows[rule.id] ??= {
        rule,
        dns: null,
        note: `No effect for ${decision!.peerIp}: ${reason === "outside" ? "outside its networks" : "not a public address"}. Add the address to its networks for it to apply.`,
      };

  return Object.values(rows).sort((left, right) =>
    compareRules(left.rule, right.rule),
  );
}
