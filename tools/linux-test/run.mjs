#!/usr/bin/env node
/**
 * Isolated macOS-local Linux verification harness (`ZS-300` / `[GA-LINUX-0]`).
 *
 * Isolation guarantees (`docs/WORK.md`):
 * - Uses ONLY dedicated Colima profile `burnish-linux` (`--activate=false`)
 *   and explicit Docker context `colima-burnish-linux`.
 * - NEVER touches `colima-hindsight` (Vikunja host VM) or changes the host's
 *   default Docker context.
 * - Shadows `/workspace/.zig-cache`, `/workspace/zig-out`, and `/zig-global-cache`
 *   with Linux-native ext4 Docker named volumes so macOS `.zig-cache` and `zig-out`
 *   are never polluted and Linux tests execute on fast native ext4.
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DOCKERFILE = path.join(__dirname, "Dockerfile");

const DEFAULT_PROFILE = "burnish-linux";
const ALLOWED_PROFILE_RE = /^burnish-[a-z0-9-]+$/;
const FORBIDDEN_PROFILES = new Set(["hindsight", "default"]);
const IMAGE_NAME = "burnish-linux-test:0.17.1";
const VOL_LOCAL_CACHE = "burnish-linux-local-cache";
const VOL_GLOBAL_CACHE = "burnish-linux-global-cache";
const VOL_ZIG_OUT = "burnish-linux-out";

function sanitizedEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  // Never inherit ambient Docker/Colima targeting overrides so explicit `--context`
  // and `docker context show` checks cannot be redirected or blinded.
  delete env.DOCKER_HOST;
  delete env.DOCKER_CONTEXT;
  delete env.COLIMA_PROFILE;
  return env;
}

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, {
    cwd: opts.cwd ?? REPO_ROOT,
    env: sanitizedEnv(opts.env),
    stdio: opts.capture ? ["ignore", "pipe", "pipe"] : "inherit",
    encoding: "utf8",
    timeout: opts.timeoutMs ?? 0,
  });
  if (res.error) throw res.error;
  return res;
}

function parseArgs(argv) {
  const opts = {
    action: "suite",
    suite: "all",
    explicitSuite: false,
    profile: DEFAULT_PROFILE,
    cpus: 4,
    memory: 6,
    disk: 30,
    buildImage: false,
    execCmd: null,
    testFilter: null,
    privileged: false,
    dryRun: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") opts.action = "help";
    else if (a === "--status") opts.action = "status";
    else if (a === "--stop-vm") opts.action = "stop-vm";
    else if (a === "--build-image") opts.buildImage = true;
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--net-admin") opts.privileged = true;
    else if (a === "--profile" && i + 1 < argv.length) opts.profile = argv[++i];
    else if (a === "--suite" && i + 1 < argv.length) {
      opts.action = "suite";
      opts.suite = argv[++i];
      opts.explicitSuite = true;
    } else if (a === "--exec" && i + 1 < argv.length) {
      opts.action = "exec";
      opts.execCmd = argv[++i];
    } else if (a === "--test-filter" && i + 1 < argv.length) {
      opts.testFilter = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${a}`);
    }
  }
  const normalizedProfile = opts.profile.toLowerCase();
  if (FORBIDDEN_PROFILES.has(normalizedProfile) || !ALLOWED_PROFILE_RE.test(opts.profile)) {
    throw new Error(
      `Refusing to operate on non-isolated Colima profile '${opts.profile}' (must match ${ALLOWED_PROFILE_RE})`,
    );
  }
  return opts;
}

const HELP = `Usage: node tools/linux-test/run.mjs [options]

Actions:
  --suite <name>        Run Linux test suite (default: all)
                        Choices: all | core | product | client | http | c-client | cli | bindings | x86_64-check
  --build-image         Build/refresh Docker image (${IMAGE_NAME}) before running
                        (When passed alone without --suite/--exec/--test-filter, only builds the image)
  --exec "<sh cmd>"     Execute an arbitrary shell command inside the Linux container
  --status              Show Colima/Docker isolation status without modifying anything
  --stop-vm             Stop the dedicated ${DEFAULT_PROFILE} Colima VM to reclaim host RAM

Options:
  --profile <name>      Dedicated Colima profile (default: ${DEFAULT_PROFILE}; must match burnish-*)
  --test-filter <str>   Pass -Dtest-filter=<str> to Zig test suites
  --net-admin           Grant CAP_NET_ADMIN for tc/iptables Linux Chaos experiments
  --dry-run             Print resolved action/Docker command without executing
`;

function dockerContextFor(profile) {
  return `colima-${profile}`;
}

function getDefaultContext() {
  const res = run("docker", ["context", "show"], { capture: true, timeoutMs: 10_000 });
  return res.status === 0 ? res.stdout.trim() : "";
}

function isProfileRunning(profile) {
  const res = run("colima", ["list", "--json"], { capture: true, timeoutMs: 15_000 });
  if (res.status !== 0) return false;
  for (const line of res.stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const obj = JSON.parse(trimmed);
      if (obj.name === profile && String(obj.status).toLowerCase() === "running") return true;
    } catch (_) {}
  }
  return false;
}

function ensureVm(opts) {
  const ctxBefore = getDefaultContext();
  if (!isProfileRunning(opts.profile)) {
    const colimaArch = process.arch === "x64" ? "x86_64" : "aarch64";
    console.log(`[linux-test] Starting isolated Colima profile '${opts.profile}' (--activate=false, arch=${colimaArch})...`);
    const res = run("colima", [
      "start",
      "--profile",
      opts.profile,
      "--activate=false",
      "--cpu",
      String(opts.cpus),
      "--memory",
      String(opts.memory),
      "--disk",
      String(opts.disk),
      "--arch",
      colimaArch,
    ]);
    if (res.status !== 0) {
      throw new Error(`Failed to start Colima profile '${opts.profile}' (exit ${res.status})`);
    }
  }
  const ctxAfter = getDefaultContext();
  if (ctxBefore && ctxAfter && ctxBefore !== ctxAfter) {
    throw new Error(`Isolation violation: default Docker context changed from '${ctxBefore}' to '${ctxAfter}'`);
  }
}

function imageExists(context) {
  const res = run("docker", ["--context", context, "image", "inspect", IMAGE_NAME], {
    capture: true,
    timeoutMs: 15_000,
  });
  return res.status === 0;
}

function ensureImage(context, forceBuild) {
  if (!forceBuild && imageExists(context)) return;
  console.log(`[linux-test] Building Docker image ${IMAGE_NAME} on context ${context}...`);
  const res = run(
    "docker",
    [
      "--context",
      context,
      "build",
      "-t",
      IMAGE_NAME,
      "-f",
      DOCKERFILE,
      __dirname,
    ],
    { env: { DOCKER_BUILDKIT: "1" } },
  );
  if (res.status !== 0) {
    throw new Error(`Docker build failed with exit code ${res.status}`);
  }
}

function shellQuote(arg) {
  return `'${String(arg).replace(/'/g, `'\\''`)}'`;
}

function buildSuiteCommand(suite, testFilter) {
  const filterArg = testFilter ? ` -Dtest-filter=${shellQuote(testFilter)}` : "";
  const bindingsCmd = [
    "zig build c-client",
    "cc -std=c11 -Wall -Wextra -Werror -Izig-out/include bindings/c/smoke_test.c -Lzig-out/lib -Wl,-rpath,$PWD/zig-out/lib -lburnish_client -lpthread -o /tmp/burnish_c_smoke",
    "rm -f /tmp/burnish_c_smoke",
    "python3 -B -c 'import sys; sys.path.insert(0, \"bindings/python\"); import burnish_client; lib = burnish_client.load_library(\"zig-out/lib/libburnish_client.so\"); assert lib.burnish_client_abi_version() == 1; print(\"python-ctypes-so: ok\")'",
    "node --experimental-strip-types --test bindings/typescript/burnish_client.test.ts",
  ].join(" && ");

  const x86CheckCmd = [
    "PKG_CONFIG_LIBDIR=/usr/lib/x86_64-linux-gnu/pkgconfig:/usr/share/pkgconfig zig build check-cli -Dtarget=x86_64-linux-gnu",
    "PKG_CONFIG_LIBDIR=/usr/lib/x86_64-linux-gnu/pkgconfig:/usr/share/pkgconfig zig build http-gateway c-client -Dtarget=x86_64-linux-gnu --prefix /tmp/zig-out-x86_64",
    "file /tmp/zig-out-x86_64/bin/burnish-http /tmp/zig-out-x86_64/lib/libburnish_client.so",
    "rm -rf /tmp/zig-out-x86_64",
  ].join(" && ");

  switch (suite) {
    case "core":
      return `zig build test${filterArg}`;
    case "product":
      return `zig build test-product${filterArg}`;
    case "client":
      return `zig build test-client${filterArg}`;
    case "http":
      return `zig build test-http${filterArg}`;
    case "c-client":
      return `zig build test-c-client${filterArg}`;
    case "cli":
      return "zig build check-cli";
    case "bindings":
      return bindingsCmd;
    case "x86_64-check":
      return x86CheckCmd;
    case "all":
      return [
        "uname -a && zig version && node --version && python3 --version && pkg-config --modversion openssl",
        `zig build test${filterArg}`,
        `zig build test-client${filterArg}`,
        `zig build test-product${filterArg}`,
        "zig build check-cli",
        bindingsCmd,
        x86CheckCmd,
      ].join(" && ");
    default:
      throw new Error(`Unknown suite: ${suite}`);
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.action === "help") {
    console.log(HELP);
    return 0;
  }

  const context = dockerContextFor(opts.profile);
  if (opts.action === "status") {
    console.log("default_docker_context:", getDefaultContext());
    console.log("target_context:", context);
    console.log("profile_running:", isProfileRunning(opts.profile));
    run("colima", ["list"]);
    return 0;
  }

  if (opts.action === "stop-vm") {
    if (!isProfileRunning(opts.profile)) {
      console.log(`[linux-test] Colima profile '${opts.profile}' is already stopped.`);
      return 0;
    }
    const res = run("colima", ["stop", "--profile", opts.profile]);
    return res.status ?? 1;
  }

  const buildOnly =
    opts.buildImage && opts.action === "suite" && !opts.explicitSuite && !opts.testFilter;
  const containerCmd = buildOnly
    ? null
    : opts.action === "exec"
      ? opts.execCmd
      : buildSuiteCommand(opts.suite, opts.testFilter);
  const dockerArgs = buildOnly
    ? null
    : [
        "--context",
        context,
        "run",
        "--rm",
        "--init",
        "--ulimit",
        "core=0",
        "--ulimit",
        "nofile=65536:65536",
        "-v",
        `${REPO_ROOT}:/workspace`,
        "-v",
        `${VOL_LOCAL_CACHE}:/workspace/.zig-cache`,
        "-v",
        `${VOL_ZIG_OUT}:/workspace/zig-out`,
        "-v",
        `${VOL_GLOBAL_CACHE}:/zig-global-cache`,
        "-w",
        "/workspace",
        "-e",
        "ZIG_GLOBAL_CACHE_DIR=/zig-global-cache",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        ...(opts.privileged ? ["--cap-add=NET_ADMIN"] : []),
        IMAGE_NAME,
        "bash",
        "-lc",
        containerCmd,
      ];

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          profile: opts.profile,
          context,
          image: IMAGE_NAME,
          buildImage: opts.buildImage,
          buildOnly,
          dockerArgs,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  ensureVm(opts);
  ensureImage(context, opts.buildImage);
  if (buildOnly) {
    return 0;
  }

  const res = run("docker", dockerArgs);
  return res.status ?? 1;
}

try {
  process.exit(main());
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
