# Project rules

Read handoff.md, spec.md and rollout.md before starting work.

## Every feature change
- Update README.md (usage, configuration, install steps).
- Add or update tests and run them all.
- Add a CHANGELOG.md entry and bump the version when releasing.
- Update handoff.md.

## Code
- Mostly Python. Pin dependencies.
- Use configuration files or environment variables, never hardcoded paths.
- Log errors clearly; never silently skip data.

## Ask first
- Adding dependencies, changing the Parquet schema, deleting data or files.

## Never
- Commit or package secrets, logs or real network data.
- Modify source Zeek logs.
- Disable or weaken tests to make them pass.
- Deploy to prod without approval.

## Done means
Tests pass, README is current, and the package installs, upgrades and uninstalls cleanly.

## Git workflow
- One branch per chunk, created from an up-to-date main: `chunk-NN-short-name`.
- Never commit directly to main.
- When tests pass, push the branch and open a pull request. The user reviews and merges it.
- Delete the branch after merging, and start the next chunk from the updated main.
