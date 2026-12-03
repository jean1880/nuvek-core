<!--
Thanks for contributing. The title follows Conventional Commits, e.g.
"fix(scope): what is now true". See CONTRIBUTING.md.
Fill in every section that applies and delete the ones that don't. Leave no placeholder text behind.
-->

## Why

<!-- The problem or need, from the user's side: what was wrong, missing or slow, and who it affects.
Link the issue so it closes on merge. -->

Fixes #

## What changed

<!-- What a user or a maintainer will notice, one bullet per change. Name new settings, options,
commands, environment variables or config keys exactly. -->

-

## How it works

<!-- The approach, and anything a reviewer should look at closely: a tricky path, a trade-off, an
alternative you ruled out and why. Point at the files or functions to start from. -->

## How it was tested

<!-- What you ran and what you checked by hand, precise enough that a reviewer can repeat it. -->

- [ ] The checks listed in CONTRIBUTING.md pass locally
- [ ] Added or updated tests (a bug fix includes a test that fails without it)
- New or changed tests: <!-- name them -->
- Checked by hand: <!-- steps, and the result you saw -->

### Evidence

<!-- Proof the checks ran on this head commit, not an earlier one. Paste the end of the output
(the summary line with the counts), not the whole log, and mask anything secret. -->

<details>
<summary>Checks on <!-- short commit hash --></summary>

```text
paste the last lines here, ending with the test summary
```

</details>

- CI run: <!-- link, once it has run -->

## Screenshots

<!-- For any visible change. Before and after for a change, after alone for something new.
Delete this section when nothing visible changed. -->

## Risk and rollback

<!-- What could break, and for whom: stored data, config compatibility, public API, anything that
touches files outside the project or the network. Say how to back the change out. -->

## Documentation

- [ ] User-facing changes are documented (README, `docs/`)
- [ ] Release notes need an entry for this
- [ ] AGENTS.md updated if an architectural rule, invariant or module boundary changed

## Checklist

- [ ] The change is focused, and anything bigger than a small fix was discussed in an issue first
- [ ] Nothing names one machine: a host, path, port or account that would differ elsewhere is a setting
- [ ] No secret, token or private hostname in code, tests, fixtures or this description
- [ ] No `unwrap`/`expect`/`panic!` (or unhandled rejection) on runtime paths

## Follow-ups

<!-- Work left out of this pull request on purpose, and known limitations. Link issues. -->

## AI assistance

<!--
Delete this section if you used no AI tools. Otherwise, name the tools and say what they did.
You must understand and be able to explain every line. See CONTRIBUTING.md.
-->
