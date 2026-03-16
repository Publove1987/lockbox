# lockbox

Encrypted local secrets store for dev environments. Like a password manager for your `.env` files.

## Why

You have `.env` files everywhere. Some have production secrets. They're in plaintext. You `.gitignore` them and hope for the best. Lockbox encrypts them into a single file you can safely keep around.

## Install

```bash
npm install -g lockbox
```

## Quick Start

```bash
# create a vault
lockbox init

# store some secrets
lockbox set production DATABASE_URL=postgres://user:pass@host/db API_KEY=sk-live-abc123
lockbox set staging DATABASE_URL=postgres://user:pass@staging/db API_KEY=sk-test-xyz

# retrieve
lockbox get production API_KEY

# export to .env file for a service
lockbox export production --file .env

# import an existing .env
lockbox import legacy .env.old
```

## How It Works

Secrets are encrypted with AES-256-GCM. The key is derived from your password using scrypt (N=2^17, r=8, p=1) with a random 32-byte salt. Each save generates a new salt and IV.

The vault file (`.lockbox`) is a single binary blob. No headers, no metadata, no plaintext. The structure is:

```
salt(32 bytes) + iv(16 bytes) + auth_tag(16 bytes) + ciphertext
```

## Commands

| Command | Description |
|---------|-------------|
| `init` | Create a new vault |
| `set <env> KEY=val...` | Store secrets |
| `get <env> [key]` | Retrieve secrets |
| `delete <env> [key]` | Remove a key or environment |
| `list` | Show all environments |
| `export <env>` | Output as `.env` format |
| `import <env> <file>` | Import a `.env` file |
| `stats` | Vault statistics |

## Environment Variables

- `LOCKBOX_PATH` — vault file location (default: `.lockbox`)
- `LOCKBOX_PASS` — password for non-interactive use (CI/CD)

## Programmatic Usage

```typescript
import { Vault } from "lockbox";

const vault = Vault.open(".lockbox", "my-password");
vault.set("production", "API_KEY", "sk-live-abc");
vault.save();

const key = vault.get("production", "API_KEY");
const envFile = vault.exportEnv("production");
```

## Security

- AES-256-GCM authenticated encryption
- scrypt key derivation (resistant to brute force)
- Fresh random salt + IV on every save
- Vault file permissions set to 0600
- No plaintext metadata in vault file
- Zero dependencies — only Node.js crypto

## License

MIT
