#!/usr/bin/env node

import { readFileSync, existsSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { Vault } from "./index.js";

const args = process.argv.slice(2);
const command = args[0];

const VAULT_PATH = resolve(process.env.LOCKBOX_PATH ?? ".lockbox");

function usage(): never {
  console.log(`lockbox - Encrypted secrets store for dev environments

Usage:
  lockbox <command> [args]

Commands:
  init                         Create a new vault
  set <env> <KEY=value>...     Set one or more secrets
  get <env> [key]              Get a secret or entire environment
  delete <env> [key]           Delete a key or entire environment
  list                         List environments
  export <env> [--file .env]   Export environment as .env format
  import <env> <file>          Import .env file into vault
  stats                        Show vault statistics

Environment:
  LOCKBOX_PATH    Vault file path (default: .lockbox)
  LOCKBOX_PASS    Password (or use interactive prompt)

Examples:
  lockbox init
  lockbox set production DATABASE_URL=postgres://... API_KEY=sk-123
  lockbox get production DATABASE_URL
  lockbox export staging --file .env.staging
  lockbox import production .env.prod`);
  process.exit(0);
}

async function getPassword(prompt = "Password: "): Promise<string> {
  if (process.env.LOCKBOX_PASS) return process.env.LOCKBOX_PASS;

  const rl = createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((resolve) => {
    process.stderr.write(prompt);
    // Note: password won't be hidden in basic terminals
    rl.question("", (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

if (!command || command === "-h" || command === "--help") usage();

const password = await getPassword();

switch (command) {
  case "init": {
    if (existsSync(VAULT_PATH)) {
      console.error(`Vault already exists at ${VAULT_PATH}`);
      process.exit(1);
    }
    Vault.init(VAULT_PATH, password);
    console.log(`✓ Vault created at ${VAULT_PATH}`);
    break;
  }

  case "set": {
    const env = args[1];
    const pairs = args.slice(2);
    if (!env || pairs.length === 0) {
      console.error("Usage: lockbox set <env> KEY=value [KEY=value...]");
      process.exit(1);
    }
    const vault = Vault.open(VAULT_PATH, password);
    for (const pair of pairs) {
      const eq = pair.indexOf("=");
      if (eq === -1) {
        console.error(`Invalid format: ${pair} (expected KEY=value)`);
        continue;
      }
      vault.set(env, pair.slice(0, eq), pair.slice(eq + 1));
    }
    vault.save();
    console.log(`✓ Set ${pairs.length} key(s) in [${env}]`);
    break;
  }

  case "get": {
    const env = args[1];
    const key = args[2];
    if (!env) {
      console.error("Usage: lockbox get <env> [key]");
      process.exit(1);
    }
    const vault = Vault.open(VAULT_PATH, password);
    if (key) {
      const val = vault.get(env, key);
      if (val === undefined) {
        console.error(`Key "${key}" not found in [${env}]`);
        process.exit(1);
      }
      console.log(val);
    } else {
      const vars = vault.getEnv(env);
      if (!vars) {
        console.error(`Environment "${env}" not found`);
        process.exit(1);
      }
      for (const [k, v] of Object.entries(vars)) {
        console.log(`${k}=${v}`);
      }
    }
    break;
  }

  case "delete": {
    const env = args[1];
    const key = args[2];
    if (!env) {
      console.error("Usage: lockbox delete <env> [key]");
      process.exit(1);
    }
    const vault = Vault.open(VAULT_PATH, password);
    const ok = key ? vault.delete(env, key) : vault.deleteEnv(env);
    if (!ok) {
      console.error("Not found");
      process.exit(1);
    }
    vault.save();
    console.log(`✓ Deleted ${key ? `${key} from [${env}]` : `[${env}]`}`);
    break;
  }

  case "list": {
    const vault = Vault.open(VAULT_PATH, password);
    const envs = vault.listEnvs();
    if (envs.length === 0) {
      console.log("No environments");
    } else {
      for (const env of envs) {
        const vars = vault.getEnv(env)!;
        console.log(`  ${env} (${Object.keys(vars).length} keys)`);
      }
    }
    break;
  }

  case "export": {
    const env = args[1];
    if (!env) {
      console.error("Usage: lockbox export <env> [--file path]");
      process.exit(1);
    }
    const vault = Vault.open(VAULT_PATH, password);
    const output = vault.exportEnv(env);
    if (!output) {
      console.error(`Environment "${env}" not found or empty`);
      process.exit(1);
    }
    const fileIdx = args.indexOf("--file");
    if (fileIdx !== -1 && args[fileIdx + 1]) {
      writeFileSync(args[fileIdx + 1], output + "\n");
      console.error(`✓ Exported [${env}] to ${args[fileIdx + 1]}`);
    } else {
      console.log(output);
    }
    break;
  }

  case "import": {
    const env = args[1];
    const file = args[2];
    if (!env || !file) {
      console.error("Usage: lockbox import <env> <file>");
      process.exit(1);
    }
    if (!existsSync(file)) {
      console.error(`File not found: ${file}`);
      process.exit(1);
    }
    const vault = Vault.open(VAULT_PATH, password);
    const count = vault.importEnv(env, readFileSync(file, "utf-8"));
    vault.save();
    console.log(`✓ Imported ${count} keys into [${env}]`);
    break;
  }

  case "stats": {
    const vault = Vault.open(VAULT_PATH, password);
    const s = vault.stats();
    console.log(`Environments: ${s.envs}`);
    console.log(`Total keys: ${s.totalKeys}`);
    break;
  }

  default:
    console.error(`Unknown command: ${command}`);
    usage();
}
