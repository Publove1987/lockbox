import { randomBytes, scryptSync, createCipheriv, createDecipheriv } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const ALGO = "aes-256-gcm";
const SALT_LEN = 32;
const IV_LEN = 16;
const TAG_LEN = 16;
const KEY_LEN = 32;
const SCRYPT_N = 2 ** 17;

export type VaultData = {
  version: 1;
  entries: Record<string, Record<string, string>>;
};

function deriveKey(password: string, salt: Buffer): Buffer {
  return scryptSync(password, salt, KEY_LEN, { N: SCRYPT_N, r: 8, p: 1 });
}

function encrypt(data: string, password: string): Buffer {
  const salt = randomBytes(SALT_LEN);
  const iv = randomBytes(IV_LEN);
  const key = deriveKey(password, salt);
  const cipher = createCipheriv(ALGO, key, iv);

  const encrypted = Buffer.concat([cipher.update(data, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  // format: salt(32) + iv(16) + tag(16) + ciphertext
  return Buffer.concat([salt, iv, tag, encrypted]);
}

function decrypt(blob: Buffer, password: string): string {
  const salt = blob.subarray(0, SALT_LEN);
  const iv = blob.subarray(SALT_LEN, SALT_LEN + IV_LEN);
  const tag = blob.subarray(SALT_LEN + IV_LEN, SALT_LEN + IV_LEN + TAG_LEN);
  const ciphertext = blob.subarray(SALT_LEN + IV_LEN + TAG_LEN);

  const key = deriveKey(password, salt);
  const decipher = createDecipheriv(ALGO, key, iv);
  decipher.setAuthTag(tag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf-8");
}

export class Vault {
  private data: VaultData;
  private password: string;
  private filePath: string;

  constructor(filePath: string, password: string) {
    this.filePath = filePath;
    this.password = password;
    this.data = { version: 1, entries: {} };
  }

  static open(filePath: string, password: string): Vault {
    const vault = new Vault(filePath, password);
    if (existsSync(filePath)) {
      const blob = readFileSync(filePath);
      const json = decrypt(blob, password);
      vault.data = JSON.parse(json);
    }
    return vault;
  }

  static init(filePath: string, password: string): Vault {
    const vault = new Vault(filePath, password);
    vault.save();
    return vault;
  }

  save(): void {
    const dir = join(this.filePath, "..");
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const blob = encrypt(JSON.stringify(this.data), this.password);
    writeFileSync(this.filePath, blob, { mode: 0o600 });
  }

  // Environment operations
  listEnvs(): string[] {
    return Object.keys(this.data.entries);
  }

  getEnv(env: string): Record<string, string> | undefined {
    return this.data.entries[env];
  }

  setEnv(env: string, vars: Record<string, string>): void {
    this.data.entries[env] = { ...this.data.entries[env], ...vars };
  }

  deleteEnv(env: string): boolean {
    if (env in this.data.entries) {
      delete this.data.entries[env];
      return true;
    }
    return false;
  }

  // Key operations
  get(env: string, key: string): string | undefined {
    return this.data.entries[env]?.[key];
  }

  set(env: string, key: string, value: string): void {
    if (!this.data.entries[env]) this.data.entries[env] = {};
    this.data.entries[env][key] = value;
  }

  delete(env: string, key: string): boolean {
    if (this.data.entries[env]?.[key] !== undefined) {
      delete this.data.entries[env][key];
      return true;
    }
    return false;
  }

  // Export as .env format
  exportEnv(env: string): string {
    const vars = this.data.entries[env];
    if (!vars) return "";
    return Object.entries(vars)
      .map(([k, v]) => {
        const needsQuotes = v.includes(" ") || v.includes("=") || v.includes("#");
        return `${k}=${needsQuotes ? `"${v}"` : v}`;
      })
      .join("\n");
  }

  // Import from .env content
  importEnv(env: string, content: string): number {
    let count = 0;
    for (const line of content.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq === -1) continue;
      const key = trimmed.slice(0, eq).trim();
      let value = trimmed.slice(eq + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      this.set(env, key, value);
      count++;
    }
    return count;
  }

  stats(): { envs: number; totalKeys: number } {
    let totalKeys = 0;
    for (const vars of Object.values(this.data.entries)) {
      totalKeys += Object.keys(vars).length;
    }
    return { envs: Object.keys(this.data.entries).length, totalKeys };
  }
}
