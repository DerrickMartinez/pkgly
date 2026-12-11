# JumpCloud

JumpCloud is configured as a [custom OpenID Connect provider](./generic-oidc.md) with the provider ID `jumpcloud`.
It is not a separate built-in kind like Google or Microsoft Entra ID, so existing `jumpcloud` custom providers,
role mappings, and linked identities keep working without any change.

## Create the JumpCloud application

Menu names follow the JumpCloud console at the time of writing and may differ in your tenant.

1. In the JumpCloud Admin Portal, open **SSO Applications** and add a **Custom OIDC App**.
2. Set the redirect URI to `https://packages.example.com/api/user/oauth2/callback`.
3. Select **Authorization Code** as the grant type. Pkgly uses a confidential client with PKCE.
4. Note the client ID and client secret. Note the **Client Authentication Type** (Client Secret Post or Client Secret Basic).
5. Under **Attribute Mapping**, include the standard `email`, `name`, and `preferred_username` attributes.
   To map groups, enable the **groups** attribute so JumpCloud adds a `groups` claim.
6. Bind the user groups that should be able to sign in to the application.

JumpCloud's discovery document at `https://oauth.id.jumpcloud.com/.well-known/openid-configuration` lists the scopes
`openid`, `profile`, `email`, and `offline_access`. It does not list a `groups` scope, so Pkgly requests
`openid profile email` only. Groups arrive as a claim configured on the JumpCloud application, not through a scope.

## Configure Pkgly

Use **Administration → System → OAuth2 Providers → Custom OIDC providers** and select **Add JumpCloud preset**.
The preset fills these values:

| Field | Value |
| --- | --- |
| Provider ID | `jumpcloud` |
| Login label | `JumpCloud` |
| Issuer | `https://oauth.id.jumpcloud.com/` (keep the trailing slash; JumpCloud's `iss` includes it) |
| Scopes | `openid profile email` |
| Client authentication | Request body (`client_secret_post`) |

Enter the client ID and secret, set **Client authentication** to match the JumpCloud application, and select
**Fetch endpoints from issuer**. The preset button is disabled while a provider with the ID `jumpcloud` exists.

The equivalent configuration file entry is:

```toml
[[security.oauth2.generic_providers]]
id = "jumpcloud"
display_name = "JumpCloud"
enabled = true
issuer = "https://oauth.id.jumpcloud.com/"
client_id = "<client id>"
client_secret = "<supply securely>"
scopes = ["openid", "profile", "email"]
token_endpoint_auth_method = "client_secret_post"
id_token_signing_alg = "RS256"

[security.oauth2.generic_providers.endpoints]
authorization_url = "https://oauth.id.jumpcloud.com/oauth2/auth"
token_url = "https://oauth.id.jumpcloud.com/oauth2/token"
jwks_url = "https://oauth.id.jumpcloud.com/.well-known/jwks.json"

[[security.oauth2.group_role_mappings]]
provider = "jumpcloud"
group = "engineering-all"
roles = ["viewer"]
```

Group names in mappings match the claim value case-insensitively.

## Group claim formats

JumpCloud can send `groups` as a list, as a single string, or, for a constant attribute, as text that looks like a
JSON array. Pkgly accepts all of them. See [Group and role claim formats](./oauth-accounts.md#group-and-role-claim-formats).
A claim of an unsupported type never blocks the login; Pkgly ignores it and logs a warning.

## Migrating from a manual `jumpcloud` provider

No migration is needed. A manually created custom provider with the ID `jumpcloud` is the same provider the preset creates.
The preset only pre-fills the form. Role mappings that use `provider = "jumpcloud"` continue to apply.
