import { afterEach, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import {
  eventBatchSchema,
  policySchema,
  type Policy,
  type Settings,
  type GatewayReceipt,
} from "@traffic-policy/contracts";
import type { requestJson } from "@traffic-policy/core/io";
import type { gatewayHealthSchema } from "@traffic-policy/contracts/dashboard";
import { hashDocument, ServiceError } from "@traffic-policy/core/io";
import { DatabaseSync } from "node:sqlite";
import { ControllerStore } from "./store.ts";
import { deliverPolicy, exclusive } from "./machine.ts";

const directories: string[] = [];

const settings: Settings = {
  dnsReleaseMode: "require-allow",
  dnsGraceSeconds: 0,
  permissionLimit: 4096,
  trafficHistoryBytes: "268435456",
  dnsHistoryBytes: "134217728",
  blockedHistoryBytes: "106954752",
  otherHistoryBytes: "27262976",
  auditBytes: "134217728",
  collectorBytes: "134217728",
  gatewayDiskBytes: "4294967296",
  controllerDiskBytes: "8589934592",
  historyMaxAgeDays: null,
  auditMaxAgeDays: null,
  localNetworks: [],
  reverseDnsResolver: null,
};

const config = {
  gatewayUrl: "https://gateway.example.test:9443",
  tls: {
    ca: "/fixture/ca.pem",
    certificate: "/fixture/cert.pem",
    key: "/fixture/key.pem",
  },
};

afterEach(() => {
  for (const directory of directories.splice(0))
    rmSync(directory, { recursive: true });
});

async function controller() {
  const directory = mkdtempSync(
    join(process.cwd(), ".local/tmp/tests/machine-test-"),
  );

  directories.push(directory);

  const store = new ControllerStore(
    join(directory, "controller.sqlite3"),
    true,
  );

  await store.setup("fixture-only-password-long-enough", settings);

  return store;
}

const receipt = (policy: Policy): GatewayReceipt => ({
  protocolVersion: 1,
  revision: policy.revision,
  policyHash: hashDocument(policy),
  bootId: randomUUID(),
  appliedAt: new Date().toISOString(),
  permissions: 0,
});

// Answers a PUT with the submitted policy's receipt and a status read with `status`.
function gateway(status?: () => ReturnType<typeof gatewayHealthSchema.parse>) {
  return vi.fn<typeof requestJson>(
    async (url, _tls, method = "GET", body, _timeout, onResponse) => {
      onResponse?.();

      if (method === "PUT") return receipt(policySchema.parse(body));
      expect(url.pathname).toBe("/v1/status");

      if (!status) throw new Error("Unexpected gateway status request");

      return status();
    },
  );
}

it.each(["not_initialized", "enforcement_restore_failed"])(
  "sends the desired policy again when the gateway reports %s",
  async (code) => {
    const store = await controller();
    await deliverPolicy(store, config, gateway());
    expect(store.status().pending).toBe(false);

    const request = gateway(() => {
      throw new ServiceError(503, code, "No policy is confirmed");
    });

    await deliverPolicy(store, config, request);
    expect(request.mock.calls.map((call) => call[2] ?? "GET")).toEqual([
      "GET",
      "PUT",
    ]);
    expect(store.status()).toMatchObject({ pending: false, lastError: null });
  },
);

it("sends the desired policy again when the gateway restored another revision", async () => {
  const store = await controller();
  const first = store.desired();
  await deliverPolicy(store, config, gateway());

  const second = store.mutation(
    first.revision,
    "settings-updated",
    "Settings",
    (value) => value,
  );

  await deliverPolicy(store, config, gateway());
  expect(store.status().appliedRevision).toBe(second.revision);

  const request = gateway(() => ({ receipt: receipt(first) }));

  await deliverPolicy(store, config, request);
  expect(request).toHaveBeenLastCalledWith(
    expect.any(URL),
    config.tls,
    "PUT",
    second,
    undefined,
    expect.any(Function),
  );
  expect(store.status().appliedRevision).toBe(second.revision);
});

it.each(["health", "policy"])(
  "records authenticated %s replies separately from policy success and connection failures",
  async (operation) => {
    const store = await controller();
    await deliverPolicy(store, config, gateway());

    const healthy = gateway(() => ({ receipt: receipt(store.desired()) }));
    await deliverPolicy(store, config, healthy);
    expect(healthy).toHaveBeenCalledTimes(1);

    if (operation === "policy")
      store.mutation(
        store.desired().revision,
        "settings-updated",
        "Settings",
        (value) => value,
      );

    const oldContact = "2026-01-01T00:00:00.000Z";
    const sql = new DatabaseSync(store.path);
    sql.prepare("UPDATE policy SET last_seen=?").run(oldContact);
    sql.close();

    const refused = vi.fn<typeof requestJson>(
      async (_url, _tls, _method, _body, _timeout, onResponse) => {
        onResponse?.();
        throw new ServiceError(
          503,
          "kernel_operation_failed",
          "nft rejected rules",
        );
      },
    );

    await expect(deliverPolicy(store, config, refused)).rejects.toThrow(
      "nft rejected rules",
    );
    expect(refused.mock.calls[0]![0].pathname).toBe(
      operation === "health" ? "/v1/status" : "/v1/policy",
    );
    const repliedAt = store.status().lastSeen;

    expect(repliedAt).not.toBeNull();
    expect(repliedAt).not.toBe(oldContact);
    expect(store.status()).toMatchObject({
      pending: operation === "policy",
      lastError: "nft rejected rules",
    });

    const unavailable = vi.fn<typeof requestJson>(async () => {
      throw new Error("Gateway is down");
    });

    await expect(deliverPolicy(store, config, unavailable)).rejects.toThrow(
      "Gateway is down",
    );
    expect(unavailable).toHaveBeenCalledTimes(1);
    expect(store.status().lastError).toBe("Gateway is down");
    expect(store.status().lastSeen).toBe(repliedAt);
  },
);

it.each(["confirmed", "failed"])(
  "leaves the review queue intact when the current policy delivery is %s",
  async (outcome) => {
    const web = await controller();
    const machine = new ControllerStore(web.path);
    const instanceId = randomUUID();

    const policy = web.mutation(
      "1",
      "instance-created",
      instanceId,
      (value) => ({
        ...value,
        instances: [
          { id: instanceId, name: "Client", addresses: ["192.0.2.10"] },
        ],
        rules: [
          ...value.rules,
          {
            ...value.rules[0]!,
            id: randomUUID(),
            subject: { kind: "instance", instanceId },
            direction: "outgoing",
            action: "allow",
          },
        ],
      }),
    );

    const request = vi.fn<typeof requestJson>(
      async (_url, _tls, _method, body) => {
        if (outcome === "failed") throw new Error("Gateway is down");

        return receipt(policySchema.parse(body));
      },
    );

    try {
      // Seed a Request for a scope the policy already decides. A delivery that reevaluates
      // Requests would remove it, so this checks that delivery only changes gateway status.
      const sql = new DatabaseSync(web.path);
      const at = new Date().toISOString();
      sql
        .prepare("INSERT INTO requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
        .run(
          "review",
          instanceId,
          "outgoing",
          "203.0.113.10",
          6,
          443,
          "1",
          at,
          at,
          policy.rules[0]!.id,
          "needs-review",
          JSON.stringify([{ value: "192.0.2.10", at }]),
        );
      sql.close();
      const before = web.requests().requests;

      const delivery = deliverPolicy(machine, config, request);

      if (outcome === "failed")
        await expect(delivery).rejects.toThrow("Gateway is down");
      else await delivery;

      expect(machine.status()).toMatchObject(
        outcome === "failed"
          ? { lastError: "Gateway is down", pending: true }
          : {
              appliedRevision: policy.revision,
              pending: false,
              lastError: null,
            },
      );
      expect(before).toHaveLength(1);
      expect(web.requests().requests).toEqual(before);
    } finally {
      machine.close();
      web.close();
    }
  },
);

it("closes only matching gateway Requests when a new local address is reported", async () => {
  const web = await controller();
  const machine = new ControllerStore(web.path);

  try {
    const instanceId = randomUUID();
    const clientIp = "192.0.2.10";

    const registered = web.mutation(
      "1",
      "instance-created",
      instanceId,
      (policy) => ({
        ...policy,
        instances: [{ id: instanceId, name: "Client", addresses: [clientIp] }],
      }),
    );

    const observedAt = new Date().toISOString();

    machine.ingest(
      eventBatchSchema.parse({
        protocolVersion: 1,
        epoch: randomUUID(),
        sequence: "1",
        events: ["203.0.113.10", "203.0.113.11"].map((peerIp) => ({
          id: randomUUID(),
          observedAt,
          type: "blocked",
          source: "nftables",
          instanceId,
          direction: "outgoing",
          peerIp,
          protocol: 6,
          port: 443,
          sentBytes: "0",
          receivedBytes: "0",
          ruleId: registered.rules[0]!.id,
          question: null,
          details: {
            clientIp,
            catchall: true,
            sampled: true,
            appliedRevision: registered.revision,
          },
        })),
      }),
    );

    const policy = web.mutation(
      registered.revision,
      "rule-created",
      "Gateway",
      (value) => ({
        ...value,
        rules: [
          ...value.rules,
          {
            ...value.rules[0]!,
            id: randomUUID(),
            subject: { kind: "instance", instanceId },
            direction: "outgoing",
            peer: { kind: "gateway" },
            action: "allow",
          },
        ],
      }),
    );

    await deliverPolicy(machine, config, gateway());
    expect(web.status().needsReview).toBe(2);

    const report = (addresses: string[]) =>
      gateway(() => ({
        receipt: receipt(policy),
        endpoint: {
          addresses,
          dnsPort: 5353,
          machinePort: 9443,
          controllerPort: 443,
          controllerAddresses: ["192.0.2.20"],
          upstreamDns: { address: "192.0.2.53", port: 53 },
        },
      }));

    await deliverPolicy(machine, config, report(["203.0.113.12"]));
    expect(web.status().needsReview).toBe(2);
    await deliverPolicy(
      machine,
      config,
      report(["203.0.113.12", "203.0.113.10"]),
    );
    expect(web.requests().requests).toMatchObject([
      { kind: "connection", peerIp: "203.0.113.11" },
    ]);
  } finally {
    machine.close();
    web.close();
  }
});

it("runs work again after a run that finished without awaiting, and once while a run is in flight", async () => {
  let calls = 0;

  const immediate = exclusive(() => {
    calls++;
  });

  await immediate.run();
  await immediate.run();
  expect(calls).toBe(2);
  expect(immediate.running).toBeNull();

  let release!: () => void;

  const slow = exclusive(
    () =>
      new Promise<void>((resolve) => {
        calls++;
        release = resolve;
      }),
  );

  const first = slow.run();

  expect(slow.run()).toBe(first);
  await Promise.resolve();
  release();
  await first;
  expect(calls).toBe(3);
  expect(slow.running).toBeNull();
});
