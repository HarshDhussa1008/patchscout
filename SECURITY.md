# Security policy

Please report vulnerabilities in PatchScout itself privately through GitHub's
"Report a vulnerability" button (Security tab) rather than in a public issue.

## What PatchScout sends over the network

- **NVD** (services.nvd.nist.gov): application *names* (CPE keyword search) and
  vendor/product/version strings.
- **OSV.dev** (api.osv.dev): Linux distro package names and versions.
- **Homebrew API** (formulae.brew.sh) and **Repology** (repology.org): product names.
- **GitHub** (github.com release asset): a weekly download of the identity
  index. Nothing about the machine is sent.
- **Your Teams webhook / SMTP server**: the summary report, which includes the
  hostname (configurable) and the list of vulnerable/outdated applications.

No data is sent anywhere else. `patchscout scan --offline` makes no network calls.
Check your organisation's policy before sending software inventory to third parties.
