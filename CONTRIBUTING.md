# Contributing

Thank you for your interest in DNS Resolver. Issues and pull requests are welcome.

## Before you start

- For anything larger than a small fix, open an issue first so the approach can be agreed.
- Work follows the [roadmap](Documentation/ROADMAP.md), one phase at a time. Changes outside the current phase may wait.
- Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Ground rules

These protect the app's guarantees and are not negotiable:

- **No plaintext DNS**, as a transport or a fallback, anywhere. No system name lookups and no `URLSession` in the engine.
- **No silent security downgrades**: no certificate-validation bypass, no protocol downgrade, no fallback the user did not
  choose.
- **No new third-party dependencies** without discussion in an issue first.
- **No claims the evidence does not support.** Do not describe the app as leak-proof or fully fail-closed.
- Keep status truthful: the app reports what the extension observed, not what was requested.

## Development

```sh
brew install xcodegen
xcodegen generate
Scripts/test-package.sh             # package tests
```

- Swift 6 with strict concurrency. Match the style of the surrounding code.
- Debug builds use a simulated engine and never change the Mac's DNS. Tests must never touch a real configuration.
- Tests that use the network are opt-in (environment variables such as `DNS_LIVE_PROTOCOLS=1`) and must stay out of the
  default run.
- Use deterministic synchronization in tests (continuations, gates, hooks) rather than sleeps where possible.

## Pull requests

- One change per pull request, with a clear description of what changed and why.
- Add regression tests for fixed defects: a test that fails before the fix and passes after it.
- Run the package tests, and the UI tests if you changed the app.
- For changes on hot paths (the query pipeline, transports, filtering), include before-and-after Release measurements.
- If you change anything that goes into the extension, run `Scripts/extension-version.sh --update`.
- Do not commit build products, logs, signing material, provisioning profiles or personal resolver profiles (Control D or
  NextDNS identifiers, for example).

## License

By contributing, you agree that your contributions are licensed under the [Apache License, Version 2.0](LICENSE), as
described in section 5 of the licence.
