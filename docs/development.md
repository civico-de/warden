# Development

## Tests

The test suite runs on PHP 8.4 against the CiviCRM release pinned in
`info.xml`: unit and headless PHPUnit tests, static analysis, and two browser
suites that each start their own disposable containers and remove them on
exit. Both need only Docker and Node.

```sh
tests/e2e/keycloak/run.sh
tests/e2e/entra/run.sh
```

- **Keycloak** starts CiviCRM, MariaDB and a real Keycloak, signs in through
  the browser, logs the user out at Keycloak and checks that the back-channel
  notification revokes the CiviCRM session.
- **Entra** runs a local stand-in authority at Microsoft's tenant-scoped v2
  URLs. It covers client authentication, the authorization-code flow,
  first-login provisioning, App Role mapping, an unverified Entra email and
  logout. It checks Warden's side of the protocol, not a tenant's Conditional
  Access, consent or policy settings.

A third suite, [`tests/e2e/entra-live`](../tests/e2e/entra-live/README.md), signs
in against a real Entra tenant. It is run by hand and never in CI.

## Identity links and upgrade 0604

A provider's `sub` must be nonempty and at most 255 bytes. Matching is
case-sensitive. APIv4 stores `<` and `>` as `&lt;` and `&gt;`, so Warden refuses
both forms to avoid ambiguous links.

1. Verify local administrator access, pause sign-ins and writes, and take a
   restorable database backup. Record the current code version and column
   collation. Check with the provider for unsupported subjects or changes in
   case. Resolve ambiguous links with verified account ownership before
   resuming sign-ins. Never infer ownership from a matching email address.
2. Run the normal extension upgrade. Step `0604` changes
   `civicrm_warden_identity.subject` to `utf8mb4_bin`. The unique index on
   provider and subject remains in place. Existing links keep their IDs and
   values. The upgrade cannot reconstruct previously conflated accounts.
3. Verify the collation and link count against the backup. Confirm that an
   existing login reaches its expected user and a case variant cannot reuse
   that link. Resume writes only after these checks pass.
4. To roll back before reopening, restore the matching database and code
   together. Once case variants have separate links, the old unique index
   may reject them or the old lookup may select the wrong account. Pause
   sign-ins, preserve all later writes and reconcile affected links with the
   provider before restoring. Prefer a forward fix if new writes exist.

## Events

The two login events `civi.warden.resolveUser` and `civi.warden.postLogin`
are documented for other extensions in the handbook's
[Events](https://civico-de.github.io/warden/reference/#events).

## Design decisions

| ADR | Decision |
|---|---|
| [0001](adr/0001-no-oauth-client.md) | Why Warden keeps its own OIDC client instead of building on core's `oauth-client` |
| [0002](adr/0002-oidc-single-logout.md) | Why back-channel logout is stored as exact, hashed session revocations |
