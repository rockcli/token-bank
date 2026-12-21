import { loadCliConfig, resolveCliPaths, runDoctorChecks } from "../core/index.js";
import { CoordinatorClient } from "../net/client.js";

export interface DoctorCommandOptions {
  json?: boolean;
}

export async function runDoctorCommand(options: DoctorCommandOptions): Promise<void> {
  const paths = resolveCliPaths();
  const config = loadCliConfig(paths);
  const result = await runDoctorChecks({
    paths,
    coordinatorUrl: config?.coordinatorUrl,
  });

  let coordinatorOk = true;
  let coordinatorDetail: string | undefined;
  if (config) {
    try {
      const client = new CoordinatorClient({
        baseUrl: config.coordinatorUrl,
        allowInsecureHttp: config.allowInsecureHttp,
      });
      const health = await client.health();
      coordinatorDetail = `Coordinator reachable (${config.coordinatorUrl}, v${health.version}, protocol ${health.protocol_version})`;
    } catch (err) {
      coordinatorOk = false;
      coordinatorDetail = `Coordinator unreachable (${config.coordinatorUrl}): ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  const finalOk = result.ok && coordinatorOk;
  const mergedDetails =
    coordinatorDetail && !result.details.some((d) => d.includes("Coordinator"))
      ? [...result.details, coordinatorDetail]
      : result.details;
  const output = {
    ...result,
    ok: finalOk,
    ...(config ? { coordinatorReachable: coordinatorOk } : {}),
    details: mergedDetails,
  };

  if (options.json) {
    console.log(JSON.stringify(output, null, 2));
  } else {
    console.log(`Token Bank Doctor: ${finalOk ? "PASS" : "FAIL"}`);
    console.log(`  OS:                ${output.os}`);
    console.log(`  Node.js:           ${output.nodeVersion}`);
    console.log(`  Git:               ${output.gitVersion ?? "missing"}`);
    console.log(`  Codex CLI:         ${output.codexVersion ?? "missing"}`);
    console.log(`  Codex Logged In:   ${output.codexLoggedIn ? "yes" : "no"} (${output.authStore})`);
    console.log(
      `  Sandbox Isolation: ${output.sandboxIsolationOk ? "PASS" : "FAIL (SANDBOX_READ_ISOLATION_UNAVAILABLE)"}`,
    );
    if (coordinatorDetail) {
      console.log(`  Coordinator:       ${coordinatorDetail}`);
    }
    if (output.details.length > 0) {
      console.log("Details:");
      for (const detail of output.details) {
        console.log(`  - ${detail}`);
      }
    }
  }

  if (!finalOk) {
    process.exitCode = 1;
  }
}
