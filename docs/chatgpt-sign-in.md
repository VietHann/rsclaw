# ChatGPT plan sign-in (experimental)
 
This branch adds a native Rust implementation of OpenAI's official Sign in with ChatGPT for eligible locally hosted open-source clients. It does not use ChatGPT internal APIs, browser cookies, or the Codex CLI. The feature is an experimental preview; a successful build and a real user-authorized inference test are required before release.

## CLI

From a compiled build of this branch:

1. `rsclaw setup` (if not already configured).
2. `rsclaw models auth chatgpt-login` — complete sign-in and plan consent in the browser.
3. `rsclaw models auth chatgpt-models` — list the actual account's visible model slugs.
4. `rsclaw models auth chatgpt-use <slug>` — configure that model as default.
5. `rsclaw restart` — reload the local gateway.
6. `rsclaw models auth chatgpt-status` / `rsclaw models auth chatgpt-logout` — inspect or disconnect the account.

This preview does not add a choice inside the onboarding wizard or desktop UI yet. The login is for one saved account per RsClaw profile; account switching is not implemented. Existing configured fallback models are left alone, so review them if you do not want to use separately billed API credentials.

## Security and compatibility

- Use the documented authorization-code + PKCE flow, validate state and nonce, verify the identity token's RSA signature and claims using OpenAI's published JWKS.
- The returned plan-use permission is required; signing in alone cannot authorize inference. No alternative billing path or token reuse across accounts is performed by this provider.
- The access/refresh tokens are stored in a private directory under the RsClaw instance state root, with owner-only permissions and atomic replacement. Do not share, upload, or read these records into an agent conversation. Do not give agent tools access to the state/credential directory, and keep Telegram access restricted and tool approval enabled. A same-OS-user unrestricted shell is not an isolation boundary.
- The provider uses the public OpenAI Responses endpoint with redirects disabled. Unsupported request fields and Files API uploads are not used on the plan route. Local function declarations are carried in additional_tools input items; existing tool policy and approvals still apply.
- No entitlement or usage limit is bypassed. ChatGPT plan usage depends on account eligibility, consent, available models, and current plan limits. Hosted computer use, Files uploads, and audio/video are not supported by this route.
- Never paste access tokens, refresh tokens, or authorization callback URLs into bug reports. Manage app access from ChatGPT settings.

## References

- https://developers.openai.com/siwc/token-sharing-open-source
- https://developers.openai.com/siwc/token-sharing-open-source/sign-in
- https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions
- https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference
- https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations

## Verification

`cargo test --locked -p rsclaw-provider chatgpt`
`cargo check --locked -p rsclaw`

Then test sign-in/denied consent, selected-account verification, refresh, sign-out, model catalog and a short authorized Responses stream in a local profile. Confirm existing OpenAI API-key behavior is unchanged. This draft has not been compiled or tested end-to-end.
