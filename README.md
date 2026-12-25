# Kanishu Vault: the published record of each release's code

Kanishu Vault encrypts and decrypts everything in your browser. Your master password, your Secret Key and your items
never reach Kanishu's servers in readable form. That promise holds only while your browser runs the right code, and that
code comes from Kanishu's own web server.

This repository is the record of that code, kept **outside** Kanishu's servers: for every Vault release, every script
and style file the Vault pages load, with the SHA-384 fingerprint of its exact bytes. It is checked every hour by a
watcher that runs here, on GitHub, not on Kanishu's servers. You can check it yourself too, in a minute.

- `current.json`: the release Vault should be serving now.
- `releases/<release>.json`: every release ever published, kept (and `releases/<release>.sigstore.json` where it was
  also entered in the public transparency log).
- `verify.py`: the check, for you and for the watcher (Python 3, standard library only, a few hundred lines: read it).
- `.github/workflows/watch.yml`: the watcher.

## Why it lives here, and who controls what

The risk this answers: someone who secretly controls Vault's web server (an intruder, or a rogue insider) changes the
JavaScript it sends, to capture secrets as people unlock. The fingerprints inside Vault's own pages can't catch that on
their own, because the page that carries them comes from the same server. A record and a check are worth something only
where that server, and everything it holds, can't reach. So:

| Control | Who can change it | What it catches | Its limit |
|---|---|---|---|
| This repository's record | Kanishu's owner only, from the owner's own laptop, in signed commits. Rules on `main` forbid force-pushes, deletion and unsigned commits; Kanishu's GitHub organisation requires two-factor sign-in. Kanishu's web servers hold no GitHub credential, and Kanishu's own checks refuse a server that has one. | It is the reference everything else is compared with. | A GitHub organisation owner could switch the rules off. The next three controls make that visible. |
| A signed tag per release (`vault-…`) | The owner's signing key, kept on the owner's laptop. Tag rules forbid moving or deleting a release tag. | A record rewritten after the fact: the tag still points at what was published. | Whoever holds the signing key. |
| A DNS record: `_vault-release.kanishu.com` (TXT) | Kanishu's DNS account (Cloudflare, two-factor sign-in), never the web server. | The record changed here without the DNS, or the DNS without the record: the watcher compares them. | The same DNS account also runs the service in front of the site (below). |
| The public transparency log (optional per release) | Nobody: Sigstore's Rekor log is public and append-only. | A history rewritten quietly, even by someone with full control of this repository. | Only releases that were signed into it; the log shows the signer's identity. |
| The watcher (`watch.yml`) | Runs on GitHub's machines from this repository. | The server serving other bytes at a published address, a published file gone, the server saying it runs a release that isn't the published one, the DNS and the record disagreeing. | It sees what any visitor sees, not a signed-in person's own page (below). |
| Your own check | You. | Everything your browser loaded matches the record, at that moment. | Only when you check. |

## Check it yourself

**In your browser (the strongest check: it is your own page).** Open Vault's *My vault*, then the developer tools:

1. **Elements:** find the `<script type="module" src="/assets/js/bundles/vault-app.….js" integrity="sha384-…">` tag. Its
   address and its `integrity` value must be the ones `current.json` lists for that address. Your browser refuses to
   run that file unless its bytes match the `integrity` value, so a match here means your browser ran the published code.
2. **Network** (reload with the panel open, filter *JS* and *CSS*): every script and stylesheet must come from an address
   `current.json` lists, from Google Fonts (styles only), or from Cloudflare's analytics beacon. Nothing else.

**With one command** (any file the record lists; the answer must equal its `sha384` value):

```sh
curl -s https://vault.kanishu.com/assets/js/bundles/vault-app.<from current.json>.js | openssl dgst -sha384 -binary | openssl base64 -A
```

```powershell
$b = (Invoke-WebRequest -UseBasicParsing "https://vault.kanishu.com/assets/js/bundles/vault-app.<from current.json>.js").RawContentStream.ToArray()
"sha384-" + [Convert]::ToBase64String([Security.Cryptography.SHA384]::Create().ComputeHash($b))
```

**All of it:** `python3 verify.py` compares the page files, the server's own statement of what it runs
(`https://vault.kanishu.com/.well-known/kanishu-vault-release.json`) and the DNS record with `current.json`;
`python3 verify.py --all` checks every library file as well. `python3 verify.py --file saved.js` tells you whether a file
you saved is in the record.

**The DNS record:** `dig +short TXT _vault-release.kanishu.com` (or `nslookup -type=TXT _vault-release.kanishu.com`)
gives `v=kvr1 release=<release> sha256=<the SHA-256 of current.json's exact bytes>`. Check that with
`sha256sum current.json` (or `Get-FileHash current.json`).

**The signed tag:** `git tag -v vault-…` (with the owner's signing key, which GitHub lists on the signer's profile).

**The transparency log** (where `releases/<release>.sigstore.json` exists), with Sigstore's `cosign`:

```sh
cosign verify-blob --bundle releases/<release>.sigstore.json \
  --certificate-identity <signer> --certificate-oidc-issuer <issuer> releases/<release>.json
```

Signer and issuer for Kanishu's entries: *(written here by the owner with the first signed release: a role address,
never a person's own, and its sign-in provider, e.g. `https://accounts.google.com`)*.

## The watcher

`.github/workflows/watch.yml` runs every hour, after every push to `main`, and on request. It fetches this repository's
record with git (no third-party actions, no secrets) and runs `python3 verify.py --watch`, which:

1. checks the record itself (its release id, and that nobody edited it by hand);
2. asks two DNS resolvers (Google's and Cloudflare's) for the TXT record and compares it with `current.json`;
3. reads the server's statement of what it runs, and compares its release with the published one;
4. downloads the page scripts, the build files and the shared libraries every run, and the library files a few at a time
   (a burst of requests is rate-limited by the site), and compares every fingerprint.

Each kind of finding opens one issue here, so the people watching this repository are emailed; the first clear run
closes it. Bytes that differ from the record are an **alarm**: the run fails at once. A live release that isn't the
published one, a DNS record that disagrees, or a site that can't be reached is a **notice**: it fails the run only when
still open after 12 hours (a release is usually published within the hour of its deploy).

Runs and issues are public: anyone can see that the watcher ran and what it found.

## What this does, and what it doesn't

- It **detects** a change; it doesn't prevent one. Someone who controls the server can still serve altered code. The
  people who load the page before anyone notices can be affected: up to an hour before the watcher's next run, and
  without limit if the altered code is shown only to chosen signed-in people, which a check from outside can't see. Your
  own check in the browser covers your own page.
- The page's HTML, including a few small inline scripts, is made fresh for every visit (it carries your organisation's
  settings and a one-time value), so it has no fixed fingerprint and isn't in the record. The record covers every file
  the page loads.
- Two things come from elsewhere and have no fixed fingerprint: Google Fonts' stylesheets (style only, no script) and
  Cloudflare's analytics beacon, which Cloudflare adds in front of the site. Cloudflare, which sits in front of the site,
  could also change what is served; the record makes such a change visible, not impossible.
- A server that tells the watcher the truth while serving different code to signed-in people isn't caught by the
  watcher. That is what the browser check above is for.

This is the same limit every browser-based password manager has. The record narrows it and makes a change loud; it
doesn't remove it.

## The record

`current.json` and `releases/<release>.json` (format `kanishu-vault-release/1`), written with sorted keys and a
two-space indent:

```json
{
  "commit": "<the commit of Kanishu's code this was built from>",
  "files": {
    "/assets/js/bundles/vault-app.<16 hex>.js": { "kind": "page-script", "sha384": "sha384-…" },
    "/assets/js/vendor/hash-wasm-4.11.0.esm.js": { "kind": "library", "sha384": "sha384-…" },
    "/build/assets/app-….css": { "kind": "build", "sha384": "sha384-…" },
    "/vendor-assets/alpinejs-csp-3.17.5.min.js": { "kind": "shared-library", "sha384": "sha384-…" }
  },
  "format": "kanishu-vault-release/1",
  "offline_tool": { "file": "kanishu-recovery-offline.html", "sha256": "<hex>" },
  "outside": [ { "origin": "https://fonts.googleapis.com", "what": "…" } ],
  "release": "vault-<16 hex>"
}
```

- `files`: every address on `https://vault.kanishu.com` the Vault pages load, and the SHA-384 of its exact bytes,
  written as the browser's Subresource Integrity writes it. Kinds: `page-script` (the code each page runs, checked by
  every browser through the page's `integrity`), `library` (the libraries inside it, also listed with their fingerprints
  in the page's import map), `build` (the page's stylesheet and its start-up file), `shared-library` (the interface
  library and the icons' stylesheet, with `integrity` on the page).
- `release`: `vault-` and the first 16 hex of the SHA-256 over one line per file, `<address> <sha384>\n`, sorted by
  address. The same files always make the same release, wherever it is worked out; the server's statement uses it too.
- `offline_tool`: the SHA-256 of the offline recovery tool Kanishu's two key holders use, so they can compare their
  copies with a record outside Kanishu.
- `outside`: what the pages load from elsewhere, which can't be fingerprinted (above).

## Publishing a release (Kanishu's owner)

Once a Vault release is merged into Kanishu's `main` (best before it is deployed; within the hour after at the latest):

1. In Kanishu's code checkout: `git fetch origin`, `git checkout main`, `git pull --ff-only`.
2. `php kanishu-suite/common/tools/vault_release_manifest.php --publish <your clone of this repository>`. It refuses a
   commit that isn't on `main` and a record with any problem, writes `releases/<release>.json` and `current.json`, and
   prints the DNS value and the commands for the next steps.
3. Run the printed commands: a signed commit, a signed tag named after the release, one push.
4. In Cloudflare (kanishu.com → DNS), set the TXT record `_vault-release` to the printed value.
5. Optional, the transparency log: `cosign sign-blob --yes --bundle releases/<release>.sigstore.json releases/<release>.json`
   (it asks you to sign in: use the role address written under "Check it yourself"; the log is public and shows it), then commit and push the `.sigstore.json` file.

Going back to an earlier release is the same steps: the tool makes that release current again.

## Setting this repository up (once)

1. Kanishu's GitHub organisation → Settings → Authentication security → require two-factor authentication.
2. New repository in the organisation: `vault-release-fingerprints`, **Public**, empty (no README, licence or
   `.gitignore`). Nobody but the owner gets write or admin access.
3. On the owner's laptop, outside the code checkout: clone it, copy into it the contents of
   `kanishu-suite/common/tools/vault-fingerprints-repo/` (this README, `verify.py`, `.github/`), commit signed, push.
4. Signing: an SSH key kept only on the owner's laptop, with a passphrase; `git config --global gpg.format ssh`,
   `git config --global user.signingkey <path to its .pub>`, `git config --global commit.gpgsign true`,
   `git config --global tag.gpgsign true`; add the public key on GitHub as a **Signing key**.
5. Settings → Rules → Rulesets → New branch ruleset, `main` (default branch), Active: restrict deletions, block force
   pushes, require signed commits, restrict updates; bypass list: Repository admin (the owner only).
6. New tag ruleset, tags matching `vault-*`, Active, no bypass: restrict updates, restrict deletions, block force pushes.
7. Settings → Actions → General: allow only actions from the organisation (the watcher uses none); workflow permissions:
   read repository contents; require approval for workflows from all outside contributors.
8. Watch → All activity, with email notifications on. Run the watcher once by hand (Actions → Watch Vault's served code
   → Run workflow). GitHub emails a failed scheduled run to whoever last changed the schedule: the owner pushes it.
9. GitHub turns off a schedule in a public repository after 60 days with no commit, after an email warning. Each release
   is a commit; if no release comes for 50 days, re-enable it from the Actions tab (one click) or commit a signed note.
10. If Cloudflare's bot protection challenges the watcher (an issue "The watcher could not check Vault" naming 403 or
    503), add a Cloudflare rule that skips the challenge for the user agent starting `kanishu-vault-release-check`, for
    `/assets/`, `/build/`, `/vendor-assets/` and `/.well-known/kanishu-vault-release.json` only.
