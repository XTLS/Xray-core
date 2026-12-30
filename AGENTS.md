# Xray-core agent instructions

Read [CONTRIBUTING.md](CONTRIBUTING.md) for contribution and AI disclosure
rules. Use the [contributor checks](.github/CONTRIBUTOR_CHECKS.md) to choose
verification for the behavior you change.

## Before proposing code

- Check the issue and the relevant code on current `main`. Record the revision
  that exhibits the problem or defines the behavior. Search open, closed, and
  merged work by symptom and affected component or file. Read the outcome of
  any close match.
- A bug-fix PR needs an existing issue filed with the bug report template and
  a demonstrated problem. If the report or evidence is missing, establish
  what you can in diagnosis and explain what is needed for a PR.
- For a feature or refactor, use the issue to establish the use case, design
  or scope, and maintainer acceptance before implementing.
- If maintainers are already changing the affected path, check whether the
  proposed patch still fits and ask about overlapping scope when it is unclear.
- If the finding may require private disclosure, read [SECURITY.md](SECURITY.md)
  before posting details.

## Make the change

- Start at the entry point that exhibits the behavior and follow the relevant
  input through to the code that uses it. Keep the patch focused on the agreed
  change. Read the final diff for unrelated edits and abandoned attempts.
- Prefer an existing owner and its guarantees. Keep validation at the boundary
  that receives input. Check the callers before relying on a non-nil value or
  changing who closes a connection or releases a pooled buffer.
- For a simplification, identify the operation or responsibility that goes
  away and under which conditions. Follow the replacement path and report any
  work still done elsewhere. Preserve the agreed observable behavior.
- Use [the repository map](.github/CONTRIBUTOR_CHECKS.md#repository-map) to find
  the entry point. Use the project generators for generated Go files.

## Before calling a patch ready

- Verify the final patch through the affected entry point. For a fix, show
  the failure on the baseline and the result after the change when practical.
  Check a nearby supported case if it could regress. Add a regression test
  when practical and explain evidence you could not collect.
- Match the checks to the claim. A config change needs a check at the code
  that uses the option. A wire change needs the affected old/new client and
  server combinations. An optimization needs comparable before/after results
  on the relevant workload.
- In the PR, link the issue or accepted proposal where required. Describe the
  change, relevant compatibility impact, and verification on the submitted
  revision. List relevant failed, skipped, or unrun checks. The human author
  reviews the patch and responds to maintainers under
  [CONTRIBUTING.md](CONTRIBUTING.md).
