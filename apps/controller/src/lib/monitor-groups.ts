import type { MonitorSnapshot } from "@traffic-policy/contracts/dashboard";
import { serviceLabel } from "@traffic-policy/core";

type TrafficService = {
  key: string;
  instanceId: string;
  peerIp: string;
  receivedBytes: string;
  sentBytes: string;
};

type NamedAddress = Pick<
  MonitorSnapshot["names"][number],
  "instanceId" | "peerIp" | "hostname" | "domain"
>;

type DnsDenial = MonitorSnapshot["dnsDenials"][number];

function byInstance<T extends { instanceId: string }>(items: T[]) {
  const groups = new Map<string, T[]>();

  for (const item of items) {
    const group = groups.get(item.instanceId);

    if (group) group.push(item);
    else groups.set(item.instanceId, [item]);
  }

  return groups;
}

export function groupDestinations<T extends TrafficService>(services: T[]) {
  const groups = new Map<
    string,
    {
      key: string;
      instanceId: string;
      peerIp: string;
      services: T[];
      received: bigint;
      sent: bigint;
    }
  >();

  for (const service of services) {
    const key = JSON.stringify([service.instanceId, service.peerIp]);
    let group = groups.get(key);

    if (!group) {
      group = {
        key,
        instanceId: service.instanceId,
        peerIp: service.peerIp,
        services: [],
        received: 0n,
        sent: 0n,
      };
      groups.set(key, group);
    }

    group.services.push(service);
    group.received += BigInt(service.receivedBytes);
    group.sent += BigInt(service.sentBytes);
  }

  return [...groups.values()].map(({ received, sent, ...group }) => ({
    ...group,
    receivedBytes: received.toString(),
    sentBytes: sent.toString(),
  }));
}

type Traffic = { receivedBytes: string; sentBytes: string };

export function trafficTotals(items: Traffic[]) {
  return {
    receivedBytes: items
      .reduce((total, item) => total + BigInt(item.receivedBytes), 0n)
      .toString(),
    sentBytes: items
      .reduce((total, item) => total + BigInt(item.sentBytes), 0n)
      .toString(),
  };
}

export function trafficTotal(item: Traffic) {
  return BigInt(item.receivedBytes) + BigInt(item.sentBytes);
}

// A Monitor row's bar: `fill` is the row's percentage of `scale` (its instance's total), and
// `received` is the received percentage of the row's own total.
export function trafficBar(item: Traffic, scale: bigint) {
  const total = trafficTotal(item);

  const percent = (part: bigint, whole: bigint) =>
    whole > 0n ? Number((part * 10000n) / whole) / 100 : 0;

  return {
    fill: percent(total, scale),
    received: percent(BigInt(item.receivedBytes), total),
    empty: total === 0n,
  };
}

// Denied lookups join the hostname rows of their names, so a name with no traffic is listed too.
export function groupNames<
  T extends TrafficService,
  L extends { question: string; domain: string | null } = never,
>(
  peers: T[],
  names: NamedAddress[],
  lookups: L[] = [],
  showName: (peer: T, name: NamedAddress) => boolean = () => true,
) {
  const namesByAddress = new Map<string, NamedAddress[]>();

  for (const name of names) {
    const key = JSON.stringify([name.instanceId, name.peerIp]);
    const aliases = namesByAddress.get(key);

    if (aliases) aliases.push(name);
    else namesByAddress.set(key, [name]);
  }

  const domains = new Map<
      string,
      Map<
        string,
        {
          peers: T[];
          sharedPeers: (T & { names: string[] })[];
          lookup: L | null;
        }
      >
    >(),
    ungrouped: (T & { names: string[] })[] = [];

  const host = (domain: string, hostname: string) => {
    let hosts = domains.get(domain);

    if (!hosts) {
      hosts = new Map();
      domains.set(domain, hosts);
    }

    let entry = hosts.get(hostname);

    if (!entry) {
      entry = { peers: [], sharedPeers: [], lookup: null };
      hosts.set(hostname, entry);
    }

    return entry;
  };

  for (const peer of peers) {
    const aliases =
      namesByAddress.get(JSON.stringify([peer.instanceId, peer.peerIp])) ?? [];

    const shown = aliases.filter((name) => showName(peer, name));

    // An IP belongs to a name only when exactly one name was observed for it. Otherwise it is listed
    // under IP addresses with every observed name as secondary text, and each of those names shows
    // it as a shared IP whose traffic may belong to the other names.
    if (aliases.length !== 1) {
      const entry = {
        ...peer,
        names: shown.map((alias) => alias.hostname).sort(),
      };

      ungrouped.push(entry);

      for (const alias of shown)
        host(alias.domain ?? alias.hostname, alias.hostname).sharedPeers.push(
          entry,
        );

      continue;
    }

    const label = shown[0];

    if (label)
      host(label.domain ?? label.hostname, label.hostname).peers.push(peer);
  }

  for (const lookup of lookups)
    host(lookup.domain ?? lookup.question, lookup.question).lookup = lookup;

  return {
    domains: [...domains.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, hosts]) => {
        const entries = [...hosts.entries()]
          .sort(([left], [right]) => left.localeCompare(right))
          .map(([hostname, { peers: members, sharedPeers, lookup }]) => ({
            name: hostname,
            peers: members,
            sharedPeers,
            lookup,
            ...trafficTotals([...members, ...sharedPeers]),
          }));

        // A shared IP of several hostnames in the domain counts once.
        const sharedPeers = [
          ...new Map(
            entries
              .flatMap((host) => host.sharedPeers)
              .map((peer) => [peer.key, peer]),
          ).values(),
        ];

        return {
          name,
          hosts: entries,
          sharedPeers,
          ...trafficTotals([
            ...entries.flatMap((host) => host.peers),
            ...sharedPeers,
          ]),
        };
      }),
    ungrouped,
  };
}

export function monitorGroups(
  instances: MonitorSnapshot["instances"],
  roster: MonitorSnapshot["services"],
  names: NamedAddress[],
  lookups: DnsDenial[],
  search: string,
) {
  const servicesByInstance = byInstance(roster);
  const namesByInstance = byInstance(names);
  const lookupsByInstance = byInstance(lookups);

  return instances.flatMap((instance) => {
    const services = servicesByInstance.get(instance.id) ?? [];
    const observed = namesByInstance.get(instance.id) ?? [];
    const denials = lookupsByInstance.get(instance.id) ?? [];
    const matchesInstance = instance.name.toLowerCase().includes(search);
    const directAddresses = new Set<string>();
    const aliases = new Map<string, Set<NamedAddress>>();

    for (const name of observed) {
      const entries = aliases.get(name.peerIp);

      if (entries) entries.add(name);
      else aliases.set(name.peerIp, new Set([name]));
    }

    const matchingNames = new Set<NamedAddress>();

    const matching = matchesInstance
      ? services
      : services.filter((service) => {
          const details = `${instance.name} ${service.direction}`.toLowerCase();

          const label = serviceLabel(
            service.protocol,
            service.port,
          ).toLowerCase();

          const numeric = `${service.protocol} ${service.port ?? ""}`;

          const matches = (destination: string) => {
            const prefix = `${destination.toLowerCase()} ${details}`;

            return (
              `${prefix} ${label}`.includes(search) ||
              `${prefix} ${numeric}`.includes(search)
            );
          };

          if (matches(service.peerIp)) {
            directAddresses.add(service.peerIp);

            return true;
          }

          let matched = false;

          for (const name of aliases.get(service.peerIp) ?? []) {
            if (matches(`${service.peerIp} ${name.hostname}`)) {
              matchingNames.add(name);
              matched = true;
            }
          }

          return matched;
        });

    const visibleDenials = matchesInstance
      ? denials
      : denials.filter((denial) =>
          `${denial.question} ${instance.name}`.toLowerCase().includes(search),
        );

    if (!matchesInstance && !matching.length && !visibleDenials.length)
      return [];

    const peers = groupDestinations(matching);

    const named = groupNames(
      peers,
      observed,
      visibleDenials,
      (peer, name) =>
        matchesInstance ||
        directAddresses.has(peer.peerIp) ||
        matchingNames.has(name),
    );

    const destinationCount =
      named.domains.reduce((total, domain) => total + domain.hosts.length, 0) +
      named.ungrouped.filter((peer) => !peer.names.length).length;

    // Bars share the instance's byte total, including shared addresses only once.
    return [
      {
        ...instance,
        matchesInstance,
        peers,
        denials: visibleDenials,
        named,
        destinationCount,
        ...trafficTotals(peers),
      },
    ];
  });
}

type EventSummary = NonNullable<MonitorSnapshot["eventSummary"]>;

// Blocked sample rows under the rule and direction that blocked them, with the rule's counted
// packets for the instance. Rules that counted packets without sample rows are listed only for the
// instance itself: under a destination, service, or name they need not concern it. When the summary
// did not read every event in the period, a narrower view reports instance blocks instead.
export function groupBlocked(summary: EventSummary, instanceView: boolean) {
  const partial =
    summary.scannedFrom !== null ||
    summary.eventsLimited ||
    summary.eventsTruncated;

  const totals = new Map(
    summary.blockedTotals.map((total) => [
      `${total.ruleId}|${total.direction}`,
      total,
    ]),
  );

  const rules = new Map<
    string,
    {
      key: string;
      ruleId: string | null;
      direction: EventSummary["events"][number]["direction"];
      rows: EventSummary["events"];
      packets: bigint | null;
      incomplete: boolean;
    }
  >();

  for (const group of summary.events) {
    if (group.type !== "blocked") continue;
    const key = `${group.ruleId}|${group.direction}`;
    let rule = rules.get(key);

    if (!rule) {
      const total = totals.get(key);

      rule = {
        key,
        ruleId: group.ruleId,
        direction: group.direction,
        rows: [],
        packets: total ? BigInt(total.packets) : null,
        incomplete:
          total !== undefined && BigInt(total.packets) > BigInt(total.samples),
      };
      rules.set(key, rule);
    }

    rule.rows.push(group);
  }

  const unsampled = [...totals]
    .flatMap(([key, total]) =>
      rules.has(key) || BigInt(total.packets) === 0n
        ? []
        : [
            {
              key,
              ruleId: total.ruleId,
              direction: total.direction,
              rows: [],
              packets: BigInt(total.packets),
              incomplete: true,
            },
          ],
    )
    .sort((left, right) =>
      left.packets === right.packets
        ? left.key.localeCompare(right.key)
        : left.packets > right.packets
          ? -1
          : 1,
    );

  return {
    rules: [...rules.values(), ...(instanceView ? unsampled : [])],
    partial,
    // The instance counted blocked packets whose samples this narrower summary may have missed.
    instanceBlocked:
      !instanceView &&
      partial &&
      summary.blockedTotals.some((total) => BigInt(total.packets) > 0n),
  };
}
