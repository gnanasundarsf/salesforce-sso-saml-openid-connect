# Salesforce SSO: SAML and OpenID Connect

Two Salesforce Apex examples from an internal-user SSO proof of concept, adapted for reuse. Google uses OpenID Connect through a Salesforce Google Auth Provider. Microsoft Entra ID uses SAML through a Salesforce Single Sign-On configuration.

## What is included

| Integration | Handler | Tests |
|---|---|---|
| Google OIDC | [GoogleOidcRegistrationHandler](force-app/main/default/classes/GoogleOidcRegistrationHandler.cls) | [GoogleOidcRegistrationHandlerTest](force-app/main/default/classes/GoogleOidcRegistrationHandlerTest.cls) |
| Entra SAML | [EntraSamlJitHandler](force-app/main/default/classes/EntraSamlJitHandler.cls) | [EntraSamlJitHandlerTest](force-app/main/default/classes/EntraSamlJitHandlerTest.cls) |

The project also includes Contact approval fields, an email-change validation rule and the Google SSO Approver permission set. It does not contain credentials, actual tenant/user IDs, federation metadata, identity-provider configurations or production data.

Both examples assign new internal users Minimum Access - Salesforce. Confirm that profile exists and that suitable user and feature licenses are available. Review the examples for your org before enabling them. They are educational starting points.

## Google OpenID Connect

1. Create a Google Cloud project and configure Google Auth Platform (branding, audience, contact and basic identity scopes).
2. Create a Web application OAuth client. In Salesforce Setup > Auth. Providers, create a Google provider. Enter the client ID and secret securely and choose scopes openid email profile. Save.
3. Register the generated Salesforce Callback URL exactly in the Google OAuth client's Authorized redirect URIs. Test with Salesforce's Test-Only Initialization URL.
4. Deploy the Google handler, test and accompanying Contact metadata. Select the handler and an approved execution user with Manage Users.
5. For existing users, map the approved stable Google subject to an existing active internal Salesforce User's Federation ID as `google:<subject>`. Verify ownership and check for collisions first. Preserve any other SSO integration using that field.
6. For new Gmail users, a trusted administrator must verify the identity, create or select exactly one matching Contact, set SSO User Type to Internal and check Allow Google SSO. Grant Google SSO Approver only to authorized admins. A new user receives `google-jit:<subject>`. Removing approval blocks subsequent sign-ins through this new-user path. Deactivate accounts and revoke sessions separately as required.
7. Test the Single Sign-On Initialization URL in a fresh browser session. Enable the new provider under My Domain > Authentication Configuration, retaining the existing login paths.

The Contact-based example is limited to personal Gmail addresses. A managed Workspace deployment should verify the managed-domain claim and use an authoritative employee approval or provisioning process. The handler rejects explicit unverified-email claims when supplied. Confirm how the provider exposes verified email and enforce your organization's proof-of-ownership requirements before enabling creation.

[Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect) · [Salesforce Google Auth Provider](https://help.salesforce.com/s/articleView?id=sf.sso_provider_google.htm&language=en_US)

## Microsoft Entra SAML

1. Create the Salesforce Enterprise application from the Entra gallery. Select SAML, configure Identifier (Salesforce Entity ID), Reply URL (exact Salesforce ACS), and Sign-on URL (My Domain).
2. Download Entra Federation Metadata XML. In Salesforce Single Sign-On Settings, enable SAML and create the provider from metadata. Verify issuer, certificate, binding, Entity ID and generated ACS. Copy the exact ACS back to Entra if it differs.
3. Require assignment in Entra, assign approved users or groups, and apply the appropriate MFA and Conditional Access policy.
4. Configure the SAML attributes using exact names with the namespace left empty.

| Name | Entra source |
|---|---|
| EntraObjectId | user.objectid |
| User.Username | user.userprincipalname |
| User.Email | user.mail |
| User.FirstName | user.givenname |
| User.LastName | user.surname |

5. Edit the handler's `expectedProviderId` (the Salesforce SAML configuration record ID, not the Entra app ID) and `allowedUpnDomain` (for example `@example.com`). By default both are unset, so it rejects sign-ins until configured. Configure the optional existing user mapping only after independently verifying the exact Entra object ID and Salesforce User ID/username. For many existing users, use a trusted, unique directory mapping and review collisions before switching identity types.
6. Deploy and test the handler. In the Salesforce SAML provider select Federation ID and Attribute element, enter EntraObjectId, enable User Provisioning and select Custom SAML JIT with Apex handler. Select EntraSamlJitHandler and an approved execution user with Manage Users. Preserve other login methods.
7. Test first login as an assigned directory user with complete profile details. Verify the created user and profile, repeat sign-in, test denial and verify existing SSO paths. Ensure users can still reach direct admin recovery.

The example trusts the selected Salesforce SAML provider and a configured UPN suffix. It checks required claims and collisions, and keeps access permissions unchanged on repeat sign-in. The optional single-user mapping preserves an existing Federation ID used by another provider. The handler disables the CRM Content feature on created users, avoiding the lab's unnecessary feature-license assignment. JIT creates users at login. Plan separate onboarding/offboarding automation and session revocation for a production rollout.

[Microsoft Entra Salesforce tutorial](https://learn.microsoft.com/en-us/entra/identity/saas-apps/salesforce-tutorial) · [Salesforce SAML JIT handler interface](https://developer.salesforce.com/docs/platform/apex-ref/references/apex-ref/apex-interface-auth-samljithandler.html)

## Deploy and test in a dedicated test org

Use Salesforce CLI from this project directory. Authenticate to a non-production org and replace TEST_ORG with its alias. Configure any handler settings needed first.

```bash
sf org login web --alias TEST_ORG
sf project deploy start --dry-run --source-dir force-app --target-org TEST_ORG --test-level RunSpecifiedTests --tests GoogleOidcRegistrationHandlerTest --tests EntraSamlJitHandlerTest
sf project deploy start --source-dir force-app --target-org TEST_ORG --test-level RunSpecifiedTests --tests GoogleOidcRegistrationHandlerTest --tests EntraSamlJitHandlerTest
```

The metadata names are deliberately explicit. Review existing Contact fields and validation rules before deployment to an org with existing SSO configuration. A dry-run validates compilation and tests without committing changes. Browser testing remains necessary to verify real claims, MFA, account mapping, licenses and existing login methods. Keep credentials in your identity team's approved secret store.

## Validation

The reusable package passed Salesforce check-only deployment validation with eight Apex tests passing (four for each handler). A check-only deployment does not commit the components. Live sign-in with the renamed, configurable examples must be verified for each target environment.
