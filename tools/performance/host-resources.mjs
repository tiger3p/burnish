// Obtain each process's actual cost formula from the product binary. This is
// orchestration, not a second implementation of host resource accounting.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { writeFile } from "node:fs/promises";
const exec = promisify(execFile);
export async function captureHost() {
  const { stdout } = await exec("/usr/bin/vm_stat", []);
  const page = stdout.match(/page size of (\d+) bytes/)?.[1];
  if (page === undefined) throw Error("Missing host VM page size");
  const value = (name) => {
    const raw = stdout.match(
      new RegExp("^" + name + ":\\s+(\\d+)\\.", "m"),
    )?.[1];
    if (raw === undefined) throw Error("Missing host VM counter " + name);
    return Number(raw);
  };
  return {
    page_bytes: Number(page),
    swap_in_pages: value("Swapins"),
    swap_out_pages: value("Swapouts"),
  };
}
export async function prepareHost({ configs, paths, binary, limits }) {
  const processes = [];
  for (let i = 0; i < configs.length; i++) {
    delete configs[i].host_resources;
    await writeFile(paths[i], JSON.stringify(configs[i], null, 2));
    const { stdout } = await exec(binary, ["serve", paths[i], "--admission-plan"]);
    processes.push(JSON.parse(stdout).resources);
  }
  const host_resources = { limits, processes };
  for (let i = 0; i < configs.length; i++) {
    configs[i].host_resources = host_resources;
    await writeFile(paths[i], JSON.stringify(configs[i], null, 2));
  }
  // No child is launched until the product checks the whole host envelope.
  const { stdout } = await exec(binary, [
    "serve",
    paths[0],
    "--admission-plan",
  ]);
  return JSON.parse(stdout).host;
}
