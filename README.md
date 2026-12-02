> [!WARNING]
> **Security advisory (December 2026): if you self-host Strongman 1.48 or earlier, upgrade to 1.50.**
>
> Older versions have three vulnerabilities:
>
> 1. **Server file access.** An attacker with the source code could read, write or delete files on the server with a single unauthenticated request, including planting an executable PHP file. No vault or password was needed.
> 2. **Key exposure through filenames.** A vault's filename was derived from the master password by the same hash chain as its encryption key. An attacker who obtains the filename could compute the key.
> 3. **Reused keystream (two-time pad).** Every stored AES-encrypted password and note in a vault was encrypted with the same AES-CTR keystream, so someone with a copy of the vault file could recover plaintext without the key.
>
> Version 1.50 cannot open old vault files until they are migrated. See [migration/README.md](migration/README.md) for two ways to migrate.

Strongman is a **free open-source online password manager** written in javascript with a touch of php. It uses a master password combined with username and domain to create "computed" passwords (similar to [lesspass]).  It can also use AES-256 encryption to store "custom" passwords and "secure notes" on a web server. The emphasis is on **speed**, **security**, and **simplicity**.

You don't need to install Strongman in order to use it, since I host it for free public access [Open Strongman Password Manager]. The source code is available here for those who wish to self-host Strongman, for code auditing, and for collaborators.

See more information at [https://strongman.standish.xyz].

[https://strongman.standish.xyz]:https://strongman.standish.xyz/
[lesspass]:https://lesspass.com
[Open Strongman Password Manager]:https://strongman.standish.xyz/app/index.php
