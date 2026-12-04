# scrubbed-backup

A Python script that copies some folders into a git repository with the secrets taken out, then pushes it to a remote. It leaves out secret files, redacts token-shaped strings and `NAME=value` secrets in text files, and skips the paths you list. Before every push it scans the whole copy again, and it does not push if anything secret-like is left.

## Why

I wanted an off-machine history of my working folders: scripts, notes, small projects and config. Those folders also hold `.env` files, API keys pasted into notes and the odd data export. A plain `git push` of them would leak all of that, and `.gitignore` files only cover what someone remembered to list. This script builds a separate, cleaned copy instead, and the originals are never changed.

## How it works

```mermaid
flowchart TD
    A[Read config.json: sources, mirror, skip rules] --> B[Walk the source folders]
    B --> C{Secret file, skipped path, data file, too big or an email list?}
    C -- yes --> D[Leave it out. From secret files, remember the values]
    C -- no --> E[Redact known values, token-shaped strings and NAME=value secrets]
    D --> E
    E --> F{Anything secret-like left in a file?}
    F -- yes --> G[Stop. Nothing written, nothing committed]
    F -- no --> H[Write the mirror, delete files gone from the sources]
    H --> I[git commit in the mirror]
    I --> J[Scan every file in the mirror again]
    J --> K{Clean?}
    K -- no --> L[Do not push. Print file and pattern names, never values]
    K -- yes --> M[git push]
```

What counts as a secret (`scrub.py`):

- **Secret files** are never copied: `.env` and `.env.*` (but not `.env.example`), `*.pem`, `*.key`, `*.p12`, SSH keys, `.netrc`, `credentials*.json`, `*-service-account.json` and dot-files named like a token or secret. Their values are read, and any copy of those values elsewhere is redacted.
- **Token-shaped strings**: private key blocks, Stripe-style, GitHub, Slack, OpenAI- and Anthropic-style keys, AWS access key ids, Google API keys, bearer tokens, Slack webhook URLs and passwords inside URLs.
- **`NAME=value` secrets**: a random-looking value of 16 or more characters given to a name that ends in `key`, `secret`, `token` or `password`, in code (`API_KEY = "..."`, `clientSecret: '...'`) or env style (`export DB_PASSWORD=...`). Placeholders such as `your-api-key` or `xxxxxx` are kept.

Every match becomes `<redacted>`. Binary files are copied as they are, but still scanned: a token inside one stops the run.

Other files left out: anything under `skip_paths`, folders such as `node_modules` and `.git`, data and media extensions, files over `max_file_bytes`, and text files that name `max_emails_per_file` or more addresses outside `allowed_email_domains` (those are usually contact or customer lists).

## Set up

You need Python 3.11 or newer (the patterns use possessive quantifiers) and git. There is nothing else to install.

1. Copy the example config and edit it:

   ```bash
   mkdir -p ~/.config/scrubbed-backup
   cp config.example.json ~/.config/scrubbed-backup/config.json
   ```

   `sources` lists the folders (or single files) to copy and where each goes in the mirror. `skip_paths` are paths inside the mirror, such as `work/exports`.

2. Look at what would happen. This writes nothing:

   ```bash
   python3 backup.py --config ~/.config/scrubbed-backup/config.json --dry-run
   ```

3. Make the first commit, then check the mirror yourself before adding a remote:

   ```bash
   python3 backup.py --config ~/.config/scrubbed-backup/config.json --no-push
   ```

4. Add a private remote to the mirror folder (`git remote add origin ...`).

5. Run it every day with `run_daily.sh` from cron or launchd:

   ```bash
   BACKUP_CONFIG=~/.config/scrubbed-backup/config.json ./run_daily.sh
   ```

   It commits first, then runs a separate scan-and-push step, so a push only ever follows a clean scan. Exit codes: 0 ok, 1 stopped before commit, 2 setup problem, 3 leftovers found (not pushed), 4 push failed.

If a run stops on secret-like content, move the secret out of that file (into a `.env` or the system keychain) or add the path to `skip_paths`. Do not loosen the check.

## Tests

The tests plant fake secrets in a temporary folder tree, back it up into a temporary mirror with a local bare repository as its remote, and check that every planted value is redacted, that skipped files stay out, and that a leftover blocks the push. Fake tokens are built at runtime by concatenation, so the repository itself holds nothing that looks like a real key.

```bash
python3 -m unittest discover -s tests -v
```

## Code layout

| File | What it does |
|---|---|
| `backup.py` | Walks the sources, builds and commits the mirror, scans it and pushes. Command-line entry point. |
| `scrub.py` | Secret file names, token patterns, `NAME=value` detection, redaction and the leftover check. No file access. |
| `run_daily.sh` | Daily runner: commit, then scan and push only if clean. |
| `config.example.json` | Example config with invented paths. |
| `tests/test_scrub.py` | Unit tests for the patterns and the redaction. |
| `tests/test_backup.py` | End-to-end tests with throwaway git repositories. |

## Limits

- Pattern matching finds known shapes and obvious assignments. It will not find a password written in a sentence. Keep the remote private.
- Git history keeps everything that was ever pushed. If a secret does get through, rotate it; deleting the file is not enough.

## License

MIT. See [LICENSE](LICENSE).
