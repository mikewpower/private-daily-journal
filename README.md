**Configuration:** The project URL and publishable key are already configured in this package. Skip manual key replacement.

# Private Journal — setup guide

This is a small installable web journal. Journal entry contents (title, mood, and body) are encrypted in the browser with AES-256-GCM before being sent to Supabase. The encryption key is derived locally from your separate vault password using PBKDF2-HMAC-SHA-256.

## What is free, and what is not
The intended setup uses free tiers:
- Supabase free tier for authentication and encrypted data storage.
- GitHub Pages for static hosting.
- Android Chrome's "Add to Home screen" to install it like an app.

These are third-party services, but no paid plan is required for the basic setup. Free-tier limits and terms can change. You need an internet connection for account login and cloud synchronization.

## 1. Create a Supabase project
1. Create a project at https://supabase.com/ and choose the free plan.
2. In Project Settings → API, copy the Project URL and the `anon` / publishable public key.
3. Open `app.js` and replace `YOUR_SUPABASE_PROJECT_URL` and `YOUR_SUPABASE_ANON_KEY`.
4. Never use the `service_role` key in this app.

## 2. Create the database table
1. In Supabase, open SQL Editor.
2. Paste all contents of `supabase_setup.sql` and run it.
3. Confirm `journal_entries` exists and Row Level Security is enabled.

## 3. Publish the app on GitHub Pages
1. Create a private or public GitHub repository (GitHub Pages availability depends on account/repository settings; a public repository is the simplest free option).
2. Upload the files in this folder to the repository root.
3. In repository Settings → Pages, choose deployment from the `main` branch and `/ (root)`.
4. Open the published HTTPS URL.

Because the browser app contains the Supabase public/anon key, do not treat the website source as secret. Database protection comes from Supabase Row Level Security and client-side encryption.

## 4. First use
1. Open the website and create an account with email and an account password.
2. Confirm your email if Supabase asks you to.
3. Sign in, then choose a separate vault password of at least 12 characters.
4. Use the same vault password on each device to decrypt your entries.
5. On Android Chrome, open the site menu and choose "Add to Home screen".

## Important security and recovery notes
- The vault password is never sent to Supabase. A small encrypted verifier is stored so the app can reject an incorrect vault password. If you forget it, entries cannot be decrypted. There is no password reset for the encrypted contents.
- Keep your vault password in a reputable password manager and keep encrypted backup exports in a safe place.
- The app currently encrypts entry content, title, and mood. The entry date and basic record metadata remain visible to Supabase.
- This starter version does not encrypt photos because photo storage and backup need a separate design.
- The app does not store your vault password or derived key after you sign out. Do not use a shared or untrusted computer.
- Use a unique account password and vault password. Enable email confirmation in Supabase.
- This is a starter implementation, not a professionally audited security product. For sensitive use, have the code reviewed before relying on it.
- Free service quotas and availability are controlled by the providers and may change.

## Current feature set
- Email/password account sign-in and registration.
- Separate client-side vault password.
- Daily entries with title, mood, and body.
- Encrypted cloud synchronization.
- Encrypted backup export and restore.
- Responsive layout for desktop and mobile.
Private Daily Journal - Version 1.0
