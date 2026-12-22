# Radish 0.2.6

A small console release. Nothing changes in how sign-ins are decided, and upgrading from 0.2.5 needs
no configuration change.

## New

- **Prompt for Claude** under *Work Centers › Device types › Other OIDC application*: a ready text
  that tells a coding assistant how to add Radish sign-in to your own application, or how to repair
  one that does not work. Choose a public client or one with a secret; the issuer, client ID and
  application URL from the guide form are filled in. The client secret is never put in the prompt.

## Improved

- The page menu (Policy sets, Authorization profiles, Shell profiles and so on) stays in view under the
  header while a page scrolls, and choosing another page starts at its top.
- The *Other OIDC application* guide says when to tick *Public client*, and that the role an
  application receives comes from the rule's *App result (OIDC)*, not from the rule's name.
