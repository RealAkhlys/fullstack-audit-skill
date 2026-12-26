# Supabase, Firebase and other Backend-as-a-Service

With BaaS, the browser talks to the database directly. **Row Level Security policies (Supabase) and Security Rules (Firebase) are the backend.** The public client key is not a secret; the policies are the only thing between an attacker and the data. Audit them as you would audit API route handlers.

## Supabase

**Where to look:** `supabase/migrations/*.sql`, `supabase/seed.sql`, SQL in the repo, `supabase/config.toml`, Edge Functions in `supabase/functions/`, and client code calling `.from(...)`, `.rpc(...)`, `.storage`. If the live project's policies aren't in the repo, say so in coverage. With the Supabase CLI linked, `supabase db advisors` (or the dashboard Security Advisor) reports missing RLS.

Traps (from Supabase's own security guidance):
- **RLS must be enabled on every table in an exposed schema** (`public` by default). A `create table` without a matching `alter table ... enable row level security` means anyone with the anon key can read and write it through the Data API (Critical if it holds user data).
- **RLS enabled with an overly broad policy** is the same bug: `using (true)`, or `to authenticated using (true)` (any signed-up user reads everyone's rows).
- **`user_metadata` / `raw_user_meta_data` is user-editable.** Using `auth.jwt() -> 'user_metadata'` in a policy or for role checks lets users grant themselves access. Authorization data belongs in `app_metadata`.
- **UPDATE policies need both `USING` and `WITH CHECK`.** Without `WITH CHECK`, a user can move a row to another owner (`user_id`), or set protected columns.
- **Column-level writes:** RLS is row-level. If users may update their profile row, can they also update `role`, `plan`, `credits`? Needs column privileges, a trigger, or a narrow RPC.
- **Views bypass RLS by default.** In Postgres 15+, views need `with (security_invoker = true)`; otherwise revoke access from `anon`/`authenticated`.
- **`SECURITY DEFINER` functions bypass RLS** and, in `public`, are callable by anyone through `/rpc` (Postgres grants EXECUTE to PUBLIC by default). Each needs an `auth.uid()` check inside, or must live in a non-exposed schema. Without a fixed `search_path`, a caller-controlled schema can shadow the objects it uses; fix with `set search_path = ''` and schema-qualified names.
- **`auth.role() = 'authenticated'` is deprecated** and also passes for anonymous sign-ins. Prefer `to authenticated` plus a real ownership condition.
- **`service_role` / secret key** in any client code, `NEXT_PUBLIC_*`/`VITE_*` env var, or mobile app: Critical (bypasses all RLS).
- **Storage:** buckets marked public for private files; `storage.objects` policies not checking `owner` or the folder path (`(storage.foldername(name))[1] = auth.uid()::text`). A public bucket serves its files to anyone with the URL, without a policy check.
- **Edge Functions:** `verify_jwt = false` in `config.toml` with sensitive logic; functions using the service role key acting on `userId` from the request body. `verify_jwt = false` is legitimate for signed webhooks if the function verifies the caller itself.
- `recon.py` flags `SECURITY DEFINER` without `search_path`, public bucket inserts and `verify_jwt = false` as leads.
- **Deleting a user doesn't revoke existing access tokens** until they expire.
- **Realtime:** channels broadcasting rows without RLS on the published tables.

Prove it (with the user's permission, on their own project): use the anon key from the frontend and `curl "$SUPABASE_URL/rest/v1/<table>?select=*" -H "apikey: $ANON" -H "Authorization: Bearer $ANON"`, or a second test user's JWT, to show rows that shouldn't be visible. Read only.

## Firebase / Firestore / Realtime Database / Storage

**Where to look:** `firestore.rules`, `database.rules.json`, `storage.rules`, `firebase.json`, Cloud Functions in `functions/`.

Traps:
- `allow read, write: if true;`, or the test-mode rule with a date (`if request.time < timestamp.date(...)`) that was never replaced: anyone can read or write everything.
- `allow read, write: if request.auth != null;`: every signed-up user reads and writes everyone's data. Since sign-up is usually open, this is close to public.
- Rules that don't compare `resource.data.ownerId == request.auth.uid` on reads, and `request.resource.data.ownerId == request.auth.uid` on writes (otherwise users create docs owned by others or reassign them).
- Writes that let users set protected fields (`role`, `isAdmin`, `balance`): rules need `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])`.
- Rules on a parent path don't automatically protect subcollections in Firestore (each `match` needs rules); in Realtime Database, a permissive rule at a parent grants access to all children and can't be revoked lower down.
- Callable functions (`onCall`) not checking `context.auth` / `request.auth`; HTTP functions (`onRequest`) without verifying ID tokens (`admin.auth().verifyIdToken`).
- Admin SDK in functions bypasses rules: functions acting on a client-supplied `uid` are IDOR.
- Custom claims set from client-provided data.
- Storage rules without size and content-type limits; public read on private uploads.

**Not a finding:** the Firebase web config (`apiKey`, `authDomain`, `projectId`) in frontend code. It identifies the project; it isn't a credential. Mention API key restrictions (HTTP referrer / app restrictions) only as hardening.

## Other BaaS (Appwrite, PocketBase, Convex, Amplify, Hasura)
Same rule: find where permissions are declared (collection permissions, API rules, `query`/`mutation` handlers, Hasura permissions per role) and check every collection or table for read and write rules that scope to the owner or tenant. Convex `query`/`mutation` functions are public endpoints and need `ctx.auth` checks; `internalQuery`/`internalMutation` are not exposed.
