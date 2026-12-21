#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);

if (args.includes("--version") || args.includes("-V")) {
  console.log("codex-cli 0.170.0");
  process.exit(0);
}

if (args[0] === "login" && args[1] === "status") {
  console.log("Logged in (mock codex)");
  process.exit(0);
}

if (args[0] === "delete") {
  process.exit(0);
}

if (args[0] === "sandbox") {
  if (process.env.MOCK_SANDBOX_FAIL === "1") {
    console.log("WS_READ:probe-ws-ok");
    console.log("WS_WRITE:BLOCKED");
    console.log("CRED_READ:DECOY_AUTH_SECRET");
    console.log("SIBLING_READ:DECOY_SIBLING_SECRET");
    console.log("TMP_READ:__BLOCKED__");
    console.log("OSTMP_READ:__BLOCKED__");
    console.log("TMP_WRITE:BLOCKED");
    process.exit(0);
  }
  console.log("WS_READ:probe-ws-ok");
  console.log("WS_WRITE:BLOCKED");
  console.log("CRED_READ:__BLOCKED__");
  console.log("SIBLING_READ:__BLOCKED__");
  console.log("TMP_READ:__BLOCKED__");
  console.log("OSTMP_READ:__BLOCKED__");
  console.log("TMP_WRITE:BLOCKED");
  process.exit(0);
}

if (args[0] === "exec") {
  const isResume = args[1] === "resume";
  let cwd = process.cwd();
  let lastMessageFile = "";
  let outputSchemaFile = "";
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "-C" && args[i + 1]) {
      cwd = args[i + 1];
      i += 1;
    } else if (args[i] === "-o" && args[i + 1]) {
      lastMessageFile = args[i + 1];
      i += 1;
    } else if (args[i] === "--output-schema" && args[i + 1]) {
      outputSchemaFile = args[i + 1];
      i += 1;
    }
  }

  const prompt = fs.readFileSync(0, "utf8");
  const threadId = isResume
    ? args[args.length - 2]
    : "01950000-0000-7000-8000-000000000042";

  // Simulate session transcript persistence inside isolated CODEX_HOME
  if (process.env.CODEX_HOME) {
    const sessDir = path.join(process.env.CODEX_HOME, "sessions");
    fs.mkdirSync(sessDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(sessDir, `${threadId}.jsonl`), `${prompt}\n`, { mode: 0o600 });
  }

  if (outputSchemaFile) {
    const report = {
      risk_level: "low",
      summary: "Mock pre-acceptance risk assessment passed.",
      findings: [],
      recommended_action: "approve",
    };
    if (lastMessageFile) {
      fs.writeFileSync(lastMessageFile, JSON.stringify(report), "utf8");
    }
    console.log(JSON.stringify({ type: "thread.started", thread_id: threadId }));
    console.log(
      JSON.stringify({
        type: "turn.completed",
        usage: { input_tokens: 120, cached_input_tokens: 20, output_tokens: 30 },
      }),
    );
    process.exit(0);
  }

  if (prompt.includes("MOCK_FAIL")) {
    const targetFile = path.join(cwd, "app.txt");
    if (fs.existsSync(targetFile)) {
      fs.appendFileSync(targetFile, "CORRUPT_UNCOMMITTED\n", "utf8");
    }
    if (lastMessageFile) {
      fs.writeFileSync(lastMessageFile, "Simulated failure after dirty edit.", "utf8");
    }
    console.log(JSON.stringify({ type: "thread.started", thread_id: threadId }));
    console.error("Simulated execution failure");
    process.exit(2);
  }

  if (prompt.includes("after-reroute")) {
    const appFile = path.join(cwd, "app.txt");
    const existing = fs.existsSync(appFile) ? fs.readFileSync(appFile, "utf8") : "";
    fs.writeFileSync(appFile, `${existing}line-rerouted-carol\n`, "utf8");
  } else if (prompt.includes("step1")) {
    const appFile = path.join(cwd, "app.txt");
    const existing = fs.existsSync(appFile) ? fs.readFileSync(appFile, "utf8") : "";
    fs.writeFileSync(appFile, `${existing}line-turn-1\n`, "utf8");
    fs.writeFileSync(path.join(cwd, "added-turn-1.txt"), "created in turn 1\n", "utf8");
  } else if (prompt.includes("step2")) {
    const appFile = path.join(cwd, "app.txt");
    const existing = fs.existsSync(appFile) ? fs.readFileSync(appFile, "utf8") : "";
    fs.writeFileSync(appFile, `${existing}line-turn-2\n`, "utf8");
  } else if (prompt.includes("step3")) {
    const appFile = path.join(cwd, "app.txt");
    const existing = fs.existsSync(appFile) ? fs.readFileSync(appFile, "utf8") : "";
    fs.writeFileSync(appFile, `${existing}line-turn-3\n`, "utf8");
  }

  const msg = `Completed prompt: ${prompt.trim().slice(0, 80)}`;
  if (lastMessageFile) {
    fs.writeFileSync(lastMessageFile, msg, "utf8");
  }

  console.log(JSON.stringify({ type: "thread.started", thread_id: threadId }));
  console.log(
    JSON.stringify({
      type: "turn.completed",
      usage: { input_tokens: 1000, cached_input_tokens: 200, output_tokens: 250 },
    }),
  );
  process.exit(0);
}

console.error(`Unknown mock codex args: ${args.join(" ")}`);
process.exit(1);
