# Release rules for contributors and agents

- Read VERSION, CHANGELOG.md and the current base branch before editing. Keep
  one stable MAJOR.MINOR.PATCH per bundle. Start new components at 1.0.0.
- Every PR changing a bundled file must increase VERSION once relative to
  current main. Choose the largest impact in the PR. PATCH covers compatible
  fixes, packaging, tests and docs. MINOR adds compatible functionality or
  a script. MAJOR removes a component or breaks a public contract, default,
  output format, switch or supported platform. Reset lower fields to zero.
- For each changed script implementation bump its $script:Version using the
  same rules independently. For a changed module update ModuleVersion in its
  manifest. Keep unaffected components unchanged. A brand new script is a
  bundle MINOR. CI-only edits need no bundle bump.
- Add a dated heading and meaningful notes under PowerShell-Library and
  each changed component in CHANGELOG.md, newest first. Update README.md
  for new scripts. Keep the table and examples free of private data.
- Stage all intended files, then run python tools/release.py --ref :index
  --base origin/main (one line). Inspect the manifest and ZIP. Run the
  Pester and analyzer checks from README.md. Recheck against current main
  before merging. Resolve version collisions by incrementing again.
- Never commit archives, local reports, credentials or test output. Only
  the release job publishes a tested main commit. Never replace an existing
  tag or release. A correction gets a new version.
