// Four-process cost fixture. Source ownership and journal/read replicas are
// independent: node 19 owns source; no node holds every read partition.
import { createServer } from "node:net";
import { spawn } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { prepareHost } from "./host-resources.mjs";
import { localFixture } from "./fixture.mjs";

async function freePort() {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  await new Promise((resolve, reject) =>
    server.close((e) => (e ? reject(e) : resolve())),
  );
  return port;
}
const processEnvironment = Object.fromEntries(
  ["PATH", "HOME", "TMPDIR", "LANG", "BURNISH_ENCRYPTION_KEY"]
    .filter((k) => process.env[k])
    .map((k) => [k, process.env[k]]),
);
export async function clusterFixture({
  output,
  shards,
  secret,
  binary,
  hostLimits,
  definitions,
  envelope,
}) {
  const ids = [19, 20, 21, 22],
    ports = await Promise.all(
      ids.map(async () => ({
        native: await freePort(),
        peer: await freePort(),
      })),
    );
  const readCopies = envelope?.read_copies ?? ids.length - 1;
  if (!Number.isSafeInteger(readCopies) || readCopies < 1 || readCopies > ids.length)
    throw Error("read_copies must fit the process count");
  const ip = (port) => ({ ip4: { bytes: [127, 0, 0, 1], port } });
  const configs = ids.map((id, index) => {
    const c = localFixture({
      output: `${output}/node-${id}`,
      shards,
      secret,
      definitions,
      envelope,
    });
    c.journal.identity.node = id;
    c.journal.voters = ids;
    c.peer_listen = ip(ports[index].peer);
    c.peers = ids
      .filter((x) => x !== id)
      .map((other) => ({
        node_id: other,
        address: ip(ports[ids.indexOf(other)].peer),
      }));
    c.ingress.listen = ip(ports[index].native);
    for (const [i, s] of c.sources.entries()) {
      s.endpoint = {
        host: "127.0.0.1",
        port: ports[0].native,
        server_name: "localhost",
      };
      s.voters = envelope?.read_copies == null
        ? ids.filter((_, j) => j !== i % ids.length)
        : Array.from({ length: readCopies }, (_, offset) => ids[(i + 1 + offset) % ids.length]);
    }
    return c;
  });
  await prepareHost({
    configs,
    paths: ids.map((id) => `${output}/node-${id}.json`),
    binary,
    limits: hostLimits,
  });
  const peers = [];
  for (let i = 1; i < ids.length; i++) {
    const path = `${output}/node-${ids[i]}.json`;
    await writeFile(path, JSON.stringify(configs[i], null, 2));
    const child = spawn(binary, ["serve", path, "--diagnostics"], {
      env: processEnvironment,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const peer = {
      id: ids[i],
      child,
      stdout: "",
      stderr: "",
      snapshots: [],
      exit: null,
    };
    peer.exited = new Promise((resolve) => {
      child.once("error", (error) => {
        peer.exit = { error: String(error) };
        resolve(peer.exit);
      });
      child.once("close", (code, signal) => {
        peer.exit = { code, signal };
        resolve(peer.exit);
      });
    });
    child.stdout.on("data", (x) => (peer.stdout += x));
    child.stderr.on("data", (x) => (peer.stderr += x));
    peers.push(peer);
  }
  return {
    config: configs[0],
    pids: () => peers.map((p) => p.child.pid),
    processes: () => peers.map((p) => ({ node: p.id, pid: p.child.pid })),
    exits: () => peers.map((p) => ({ node: p.id, exit: p.exit })),
    ended: Promise.race(peers.map((p) => p.exited.then((exit) => ({ node: p.id, exit })))),
    logs: () =>
      Object.fromEntries(peers.map((p) => ["node-" + p.id, p.stdout])),
    async ready() {
      await Promise.all(
        peers.map(
          (peer) =>
            new Promise((resolve, reject) => {
              let settled = false;
              const timer = setTimeout(
                () => finish(Error(`Node ${peer.id} startup timeout: ${peer.stderr}`)),
                10000,
              );
              const listen = () => {
                if (/ready node=\d+ native=127\.0\.0\.1:(\d+)/.test(peer.stdout)) {
                  finish(null);
                }
              };
              function finish(error) {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                peer.child.stdout.off("data", listen);
                error ? reject(error) : resolve();
              }
              peer.child.stdout.on("data", listen);
              peer.exited.then(() =>
                finish(Error(`Node ${peer.id} exited during startup: ${JSON.stringify(peer.exit)} ${peer.stderr}`)),
              );
              listen();
            }),
        ),
      );
    },
    async snapshot(label) {
      await Promise.all(
        peers.map(
          (peer) =>
            new Promise((resolve, reject) => {
              if (peer.exit) {
                reject(Error(`Node ${peer.id} already exited: ${JSON.stringify(peer.exit)} ${peer.stderr}`));
                return;
              }
              let settled = false;
              const before = peer.stdout
                .split("\n")
                .slice(0, -1)
                .filter((x) => x.startsWith("diagnostics ")).length;
              const timer = setTimeout(
                () => finish(Error(`Node ${peer.id} snapshot timeout: ${peer.stderr}`)),
                5000,
              );
              function finish(error) {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                peer.child.stdout.off("data", listen);
                error ? reject(error) : resolve();
              }
              function listen() {
                const lines = peer.stdout
                  .split("\n")
                  .slice(0, -1)
                  .filter((x) => x.startsWith("diagnostics "));
                if (lines.length > before) {
                  try {
                    const value = JSON.parse(lines[before].slice(12));
                    peer.snapshots.push({ label, value });
                    if (value.snapshot?.snapshot_complete !== true)
                      throw Error(`Incomplete node ${peer.id} snapshot: ${value.error ?? "missing completion"}`);
                    finish(null);
                  } catch (error) {
                    finish(error);
                  }
                }
              }
              peer.child.stdout.on("data", listen);
              peer.exited.then(() =>
                finish(Error(`Node ${peer.id} exited during snapshot: ${JSON.stringify(peer.exit)} ${peer.stderr}`)),
              );
              peer.child.kill("SIGUSR1");
            }),
        ),
      );
    },
    async close() {
      // Only primary owned source permits. It has already fenced and stopped
      // while a quorum was live; the remaining gateway/read voters can close.
      for (const p of peers) if (!p.exit) p.child.kill("SIGTERM");
      const timer = setTimeout(() => {
        for (const p of peers) if (!p.exit) p.child.kill("SIGKILL");
      }, 10000);
      timer.unref();
      await Promise.all(peers.map((p) => p.exited));
      clearTimeout(timer);
      for (const p of peers) {
        await writeFile(`${output}/node-${p.id}.stdout.log`, p.stdout);
        await writeFile(`${output}/node-${p.id}.stderr.log`, p.stderr);
      }
      const result = peers.map((p) => ({
        id: p.id,
        exit: p.exit,
        snapshots: p.snapshots,
      }));
      await writeFile(`${output}/peers.json`, JSON.stringify(result, null, 2));
      return result;
    },
  };
}
