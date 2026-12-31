# Private Daily Journal — Version 2.0

Existing personal journal at https://mikewpower.github.io/private-daily-journal/  
Existing Supabase project: cbwadpktewferuwesnxr

## Features
- Existing account and vault password, no new account or project.
- Version 1 AES-256-GCM encryption (PBKDF2-HMAC-SHA-256, 310,000 iterations, random per-entry salt and IV). Existing ciphertext is unchanged by the migration.
- Same-date entries, archive titles, local creation-time display, moods, local keyword/date search and optional rotating prompts.
- Automatic archive synchronization every 30 seconds while the app is visible and unlocked; refresh on focus and reconnect. Explicit save uploads an entry; autosync does not mean autosave.
- Conditional edits and deletes prevent silently overwriting entries updated on another device.
- Up to three photos per entry, resized to a maximum of 1440 pixels and approximately 350 KB per photo; JPEG conversion removes original file metadata. All photo data is encrypted in the same entry payload.
- Five-minute inactivity lock, with an encrypted temporary unsaved draft while the tab remains open; saved entries remain in Supabase. Reloading/closing/signing out can lose unsaved drafts. No offline writing/sync.
- Encrypted backup export and non-overwriting restore by UUID, compatible with original V1 backups. Restore verifies each entry with your vault password, skips existing IDs, and supports retry after interrupted imports. Restore accepts files up to 150 MB.
- No CDN JavaScript or third-party analytics. Supabase Auth and PostgREST are called using the existing public publishable key and the signed-in user's JWT. Account session is held in memory only; reload requires sign-in. Sign-out targets the current device.
- Installable app manifest and PNG icons. A service worker retires stale V1 caches without caching decrypted data.

## Before updating
Read START_HERE.md in the supplied upgrade ZIP. Export an encrypted backup from the old version. Run the migration SQL only in the existing project. Upload all the website files together to the main branch.

## Privacy limitations
Entry contents (title, body, mood and photos) are encrypted. Record IDs, journal dates, creation/update times, account email and ciphertext sizes remain visible to Supabase. The vault password is never transmitted, but a weak password can be guessed offline against stolen ciphertext or the verifier. Use a long unique vault passphrase and store it safely. The app cannot recover a lost vault password.

Trust your device, browser extensions, GitHub account, and the website code: a compromised device or changed application could read data while unlocked. These changes are not a professional security audit. The database owner/service-role can access encrypted records regardless of RLS. Keep the account passwords separate, and never place a service key or a backup in GitHub. Use only the current version on each device, as older versions may omit photos when editing an entry. Do not restore using the old app.

Free plans have provider-controlled quotas and terms; photos and repeated sync use more storage/transfer than text. No new paid service is used. Keep regular encrypted backups on trusted storage.
