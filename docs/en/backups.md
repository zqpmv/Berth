# Backups

*Translated from the [Russian original](../backups.md), which is the source of truth.*

**Backups** (administrator only). One backup is one file, `berth-YYYYMMDD-HHMMSS.berthbak`.

## What is inside

- **The entire panel database**: sites, rules, snippets, CAs and certificate sources, uploaded certificates, users (with password hashes and 2FA secrets), tokens (hashes), settings, SSO, version history and the audit log. Sessions are not saved: after a restore everyone signs in again.
- **PKI from the Caddy storage**: the root and intermediate certificates and keys of all CAs (`pki/authorities/*`).
- `manifest.json`: the database schema version, the list of tables and CAs.

Secrets encrypted with the panel key (`PANEL_SECRET_KEY_FILE`) are stored decrypted inside the archive, and on restore they are encrypted with **the key of the new machine**. So moving to another machine does not require the old machine's key, only the backup password.

## Encryption

`BERTHBK1` + header (JSON) + AES-256-GCM; the key is derived from the password with Argon2id (t=3, m=64 MiB, 2 threads, 16-byte salt). The header is part of the AAD, so tampering with any byte breaks decryption. The password must be at least 12 characters long. **A backup cannot be restored without the password.**

## Creating a backup

- The "Download" button sends the file to the browser; "Save on the server" puts it in `PANEL_BACKUP_DIR` (in Docker this is the `panel_backups` volume, `/var/lib/caddy-panel/backups`, files with mode 0600).
- **Scheduled**: once every N hours (1–744), the last M automatic backups are kept (`…-auto.berthbak`), and the password for automatic backups is stored encrypted. Rotation does not touch manual backups.
- API: `POST /api/v1/backups` (the password is taken from the schedule).

Copy the files off the host (rsync, restic, cloud storage): a backup in the same volume does not protect against losing the disk.

## Restoring

**Backups → Restore**: upload the file (or select it on the server), enter the password and the word `RESTORE`.

1. The password and integrity are checked, then the version: a backup from a **newer** version of Berth (its database schema is newer than the current one) cannot be restored; update the panel first. Backups from older versions are accepted.
2. In a single transaction the contents of the database are replaced with the data from the backup.
3. The CA keys from the backup become imported CAs. Caddy uses **the same root**, so devices where it is already installed trust the certificates of the new machine without reinstalling it.
4. The configuration is applied to Caddy; the site certificates are reissued from this root.

The local address of the Caddy admin API is kept (it depends on the machine, not on the data). After a restore all sessions are terminated; sign in with an account from the backup.

## Moving to another machine

```sh
# the new machine
git clone https://github.com/zqpmv/Berth.git && cd Berth
./scripts/init-secrets.sh          # a new panel key; the old one is not needed
docker compose up -d
```

Open `http://127.0.0.1:8080`, complete the setup wizard (any temporary administrator) → **Backups → Restore** → the file and the password. The sites, users and root CA are the same as on the old machine. This is the scenario of the `TestBackupRestoreOnAnotherMachine` test: after a restore, a second panel with a different key, a different database and a different Caddy storage serves certificates that verify against the root of the first one.

Not transferred: files you uploaded manually to `/srv` in the containers, the volumes of your applications, and the `secrets/` directory.
