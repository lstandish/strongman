# Upgrading an old Strongman vault to version 1.50

**If you self-host Strongman at version 1.48 or earlier, upgrade now.** Those versions have
three serious security flaws:

1. **An attacker with the app source code could read, write or delete files on your server.**
   The ajax endpoints did not validate the vault ID they were sent. One unauthenticated request
   could read or overwrite files outside `data-source/`, including writing a PHP file the web
   server would execute.
2. **A vault's filename revealed its encryption key.** The filename was the master password
   hashed 1000 times; the AES key is the same hash taken to 5000 times. Anyone who could list
   `data-source/` could compute the key without knowing the master password.
3. **Reused keystream (two-time pad).** Every stored password and note in a vault was encrypted
   with the same AES-CTR keystream, so someone with a copy of the vault file could recover
   plaintext without the key.

Version 1.50 fixes all three. It is **not** backwards-compatible with old vault files, so each
vault must be migrated in two steps:

| Step | What changes | Tool |
|---|---|---|
| V1 | The vault file gets a new name, from a separate hash chain | `rename-V1.html` + a manual `mv` |
| V2 | Every stored password and note is re-encrypted with its own random nonce and an HMAC | `migrate-v2.html` |

Version 1.50 can still decrypt V1 records, but leaving them unconverted leaves the shared-keystream
weakness in place, and a later release will drop V1 support.

There are two ways to migrate. **Method A** (the scripts) keeps everything as it was. **Method B**
(CSV export and import) needs no shell access and no scripts, but loses some per-entry details.

---

## Before you start (both methods)

- **Don't open your vault with version 1.50 before migrating it.** The new version won't find the
  old filename, so it treats the master password as a new account and creates an empty vault
  under the new name. If that already happened, delete the empty new file before step A3.
- **Back up `data-source/`**, for example `cp -a data-source data-source.bak.$(date +%F)`. Store
  the backup outside the web root: it contains old-style filenames, which reveal their keys.
- **Check whether flaw 1 was exploited on your server.** `data-source/.htaccess` should exist and
  contain `Deny from all`. Every vault file in `data-source/` should have a 64-character hex name.
  Look across the whole app directory for `.php` files that aren't part of Strongman.

---

## Method A: migration scripts (recommended)

You need shell or file-manager access to the server's `data-source/` directory. Migrate one
vault at a time; each master password is one vault.

**A1. Upgrade the app.** Put the version 1.50 files on the server: `index.php`, `ajax/`, `js/`
and `migration/`. Leave `data-source/` alone.

**A2. Find the old and new filenames.** Open `migration/rename-V1.html` in a browser. It runs
entirely in the browser and sends nothing to the server, so you can also open it locally
from your clone of the repo. Enter the master password and click **names**. It shows:

```
old: <64 hex characters>
new: <64 hex characters>
```

The password field shows what you type, so make sure nobody can see your screen.

**A3. Rename the vault file.** On the server:

```sh
cd /path/to/strongman/data-source
ls -l OLD_NAME NEW_NAME        # OLD_NAME should exist; NEW_NAME should not
mv OLD_NAME NEW_NAME
```

If `NEW_NAME` already exists, see the first point under *Before you start*.

**A4. Re-encrypt the records.** Open `migration/migrate-v2.html` **through your web server**,
for example `https://your-host/strongman/migration/migrate-v2.html`. It needs the app's ajax
endpoints, so it doesn't work from a local file. Then:

1. Enter the master password and click **1. Dry run**. This decrypts every entry and shows a
   table without writing anything. If any row reports a problem, stop; the usual cause is a
   wrong master password.
2. Click **2. Write migrated vault** and confirm.
3. Click **1. Dry run** again. Every password and note should now say *already v2*.
4. Open Strongman and check that several stored passwords and notes display correctly.

*Single-entry vaults:* the script refuses to write a vault with only one entry, because the
server would reset that entry's last-changed date. Add a temporary second entry with Strongman,
migrate, then delete the temporary entry.

**A5. Clean up.** When every vault is migrated, delete the `migration/` directory from the server.
Once you are confident in the new vaults, securely delete the backups, which contain
old-style filenames.

---

## Method B: CSV export and import

This needs no shell access or scripts. Use it if Method A fails, or if you'd rather start a
fresh vault.

**B1. Export with the old version.** While the server still runs version 1.48 or earlier, open your
vault and go to *Settings and Tools → Account Actions → Export all password data to Keepass
compatible CSV file*. You'll get `Strongman-passwords.csv` with every entry in **plain
text**, including computed passwords, which are calculated and written out as ordinary
passwords.

**B2. Delete the old vault**, while still on the old version: *Account Actions → Remove
Strongman account*. You can also delete the file from `data-source/` after upgrading;
`rename-V1.html` shows its name as `old:`. Do not leave it in place: anyone who can read its
filename can decrypt it.

**B3. Upgrade the app** to version 1.50.

**B4. Import.** Open Strongman 1.50 and enter the same master password. It opens a new, empty
vault under the new filename. Then use *Account Actions → Import passwords from CSV file*, choose
the CSV file and click Submit. The exported column names match the importer's defaults.

**B5. Securely delete the CSV file** with `shred -u Strongman-passwords.csv` or your
platform's equivalent, and empty the trash.

**What Method B loses:**

- Every entry becomes a stored ("custom") password. Computed passwords keep their current values,
  but they are no longer recalculated from the master password.
- Per-entry settings (character rules, length, increment), categories and category names, and
  last-changed dates are reset.
- Domains and usernames are converted to lowercase.
- The old exporter doesn't escape double quotes. If a password or note contains `"`, check
  that entry after the import.

---

## Files in this directory

- `rename-V1.html`: computes a vault's old and new filenames from its master password.
- `migrate-v2.html`: re-encrypts one vault's records from V1 to V2. It has a dry-run mode.

Neither file is needed once all vaults are migrated, and neither should stay on a public server.
