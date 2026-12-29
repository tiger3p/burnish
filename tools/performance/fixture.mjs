// Explicit local diagnostic deployment; resource ceilings are fixture inputs,
// not product defaults or queue-tuning recommendations.
import { createHash } from "node:crypto";
import { availableParallelism } from "node:os";

export function localFixture({
  output,
  shards,
  secret,
  definitions = null,
  envelope = null,
}) {
  const fields = [
    { name: "title", type: "text" },
    { name: "price", type: "u64" },
  ];
  const kinds = definitions ?? [
    {
      kind: "item",
      fields,
      references: [{ name: "related", target_kind: "item" }],
    },
  ];
  let nextScope = 1;
  const sources = kinds.flatMap((definition) => {
    const count = typeof shards === "number" ? shards : (shards.get(definition.kind) ?? 1);
    return Array.from({ length: count }, (_, s) => ({
      scope: nextScope++,
      node: 19,
      kind: definition.kind,
      range: {
        first: JSON.rawJSON(String(((1n << 64n) * BigInt(s)) / BigInt(count))),
        last: JSON.rawJSON(
          String(((1n << 64n) * BigInt(s + 1)) / BigInt(count) - 1n),
        ),
      },
      fields: definition.fields,
      references: definition.references,
    }));
  });
  const MiB = 2 ** 20;
  // Derive default worker pools from host CPU parallelism (leaving headroom
  // for WAL/Application/OS/client) so deployments scale without manual tuning.
  const hostCpus = availableParallelism();
  const defaultCpuWorkers = Math.max(2, Math.min(12, hostCpus - 2));
  return {
    directory: `${output}/data`,
    journal: {
      identity: { domain: Array(16).fill(3), node: 19 },
      wal_disk_bytes: envelope?.wal_disk_bytes ?? 256 * MiB,
      ...(envelope?.wal_segment_bytes !== undefined ? { wal_segment_bytes: envelope.wal_segment_bytes } : {}),
      artifact_disk_bytes: 2 * 1024 * MiB,
    },
    sources,
    credentials: [
      {
        client: "diagnostic",
        token_sha256: [...createHash("sha256").update(secret).digest()],
      },
    ],
    ingress: {
      listen: { ip4: { bytes: [127, 0, 0, 1], port: 0 } },
      connections: 1,
      call_budget: 64,
      frame_bytes: 16 * 1024,
      input_bytes: envelope?.input_bytes ?? 64 * 1024,
      response_bytes: 64 * 1024,
      handshake_ns: 5000000000,
      drain_ns: 5000000000,
      certificate: "testdata/client-tls/localhost.pem",
      private_key: "testdata/client-tls/localhost-key.pem",
      certificate_bytes: 64 * 1024,
    },
    shutdown_ns: 5_000_000_000,
    cpu_workers: envelope?.cpu_workers ?? defaultCpuWorkers,
    data_heap_bytes: envelope?.data_heap_bytes ?? 1024 * MiB,
    control_heap_bytes: envelope?.control_heap_bytes ?? 256 * MiB,
    native_heap_bytes: envelope?.native_heap_bytes ?? 2048 * MiB,
    ...(envelope?.checkpoint_wal_bytes !== undefined ? { checkpoint_wal_bytes: envelope.checkpoint_wal_bytes } : {}),
    read: {
      runtime: {
        files: {
          disk: 1024 * MiB,
        },
      },
    },
  };
}
