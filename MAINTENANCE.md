# Maintenance and releases

## Routine checks and user reports

| Area | Frequency | When to investigate and what to do |
| --- | --- | --- |
| AWS data | Mondays at 04:17 UTC | For any [AWS data](.github/workflows/aws-data.yml) failure, ARN difference or verdict change, identify the affected types and inputs. Retry failed downloads to isolate the cause. Review candidate types and add regression tests for inputs whose verdicts changed. |
| Production dependencies | Weekly | Compare `npm audit --omit=dev --json` with the previous result. For new high or critical findings, identify affected code paths and fixed versions that day. Assign an owner and due date to each other new finding. |
| Node.js | Monthly | Check the [release schedule](https://github.com/nodejs/Release#release-schedule). When a supported line is within 90 days of end of life, start migration tests, notify users and update the support matrix. |
| User reports | On receipt | For reports of missed findings or actual harm, immediately reproduce the underlying issue and identify the affected versions and inputs. For other bugs, record the affected versions and the inputs needed to reproduce the issue. See [SECURITY.md](SECURITY.md) for all bug and vulnerability reports. |

CI tests Linux with Node.js 24.24.0 and 26. Other platforms may work but are not tested. See `engines` in package.json for the minimum runtime version.

Before changing the Node.js versions in CI, notify the repository administrator so the required check names can be updated at the same time.

## Versioning

| Change | Version bump |
| --- | --- |
| Breaking changes to plans (Plan), commands or result JSON (Result), or a new category that blocks by default | Major |
| New optional feature | Minor |
| Bug fix, including a missed finding or AWS data update that blocks a previous PASS | Patch |

Include a **Verdict changes** section in the [changelog](CHANGELOG.md) for every release. Write “None” if there are no changes. If a previous PASS now blocks, give the affected inputs, old and new verdicts, steps for users and a migration example. Update compatibility and known limitations.

## Publishing

Finalize each release in the private development repository `foo-log-inc/cfn-rehearsal-dev`. Make all fixes there. Never edit the public repository directly.

1. Record the approved development commit and its tree ID with `git rev-parse "$COMMIT^{tree}"`. Review the tree for private information and verify that the package repository URL points to the public repository.
2. Publish that tree as one commit in `foo-log-inc/cfn-rehearsal` without importing private history. Review public author fields, branches, tags, PRs, issues and Actions logs. Compare the public commit's tree ID with the recorded ID. Resolve any mismatch in development before proceeding.
3. Build from the matching trees using [Package verification](#package-verification). Compare the SHA-512 hashes of the archives. Publish only the exact verified archive. Check the packaged GitHub links while signed out and test the [reporting channel](SECURITY.md) while signed in.

### First release

1. Keep release candidates as tarballs. Never publish an RC to the npm organization. Follow [Package verification](#package-verification) in two independent environments, compare the archives byte for byte and install the candidate in an empty directory. Only publish the exact stable tarball that passed the release criteria.
2. Before the first publication, rehearse [Recovery](#recovery) once against an isolated local registry with two test versions. Verify the pin, deprecation and restored latest tag there.
3. For 1.0.0 a maintainer signs in interactively with two-factor authentication and publishes manually without an access token. This upload has no npm provenance. Complete [Registry verification](#registry-verification) immediately afterwards.

   ```sh
   npm publish "$TARBALL" --access public
   npm view @foo-log-inc/cfn-rehearsal dist-tags.latest
   ```

4. Finish verifying the next version before registering the public repository, workflow and GitHub Environment for [Trusted Publishing](https://docs.npmjs.com/trusted-publishers). Enable the npm publish permission and immediately follow [Later releases](#later-releases). Registration expires without a successful publication within two days.

### Later releases

1. Tag the release commit in the public repository and complete [Package verification](#package-verification).
2. Use the public repository workflow from 1.0.1 onwards. Require human approval for the publishing job. Grant only that job `id-token: write`. Use GitHub OIDC without npm access tokens. Publish the verified tarball unchanged.

   ```sh
   npm publish "$TARBALL" --access public --provenance
   ```

3. Verify that npm provenance points to the public repository, tagged commit and publishing workflow. Complete [Registry verification](#registry-verification).

### Registry verification

For every release, download the exact version into a separate directory. Compare its bytes and the registry integrity value with the verified archive. Set `TARBALL` to its absolute path.

   ```sh
   registry_dir=$(mktemp -d)
   downloaded=$(npm pack "@foo-log-inc/cfn-rehearsal@$VERSION" --ignore-scripts --pack-destination "$registry_dir")
   cmp "$TARBALL" "$registry_dir/$downloaded"
   npm view "@foo-log-inc/cfn-rehearsal@$VERSION" version dist.integrity
   node -e 'console.log("sha512-" + require("node:crypto").createHash("sha512").update(require("node:fs").readFileSync(process.argv[1])).digest("base64"))' "$TARBALL"
   ```

### Package verification

1. Set `VERSION` to the package.json version and match it to the tag. On both Linux systems, use the tagged commit, set `umask 022` before installation, match Node.js and npm versions and install from the lockfile. Run `npm run validate`, `npm run generate`, `npm run build` and `npm test`. Check CI on every OS and review generated documentation diffs.
2. Follow [mutation testing and package verification](scripts/verification.md). Test all modules together once. Resolve surviving mutants, execution errors and stale equivalence reasons. Compare the independent Linux tarballs byte for byte. For differences, inspect paths, contents, modes, timestamps and embedded absolute paths. Fix the source.
3. Check the file list, isolated type checks, simulated run and README and guide examples. Compare installed text and JSON output too. Save the verified tarball and production CycloneDX SBOM together. Set `TARBALL` to an absolute path or a path starting with `./`. npm can interpret `build/x.tgz` as GitHub shorthand.

## Recovery

If the first release has no working predecessor, obtain human approval and set BAD to the affected version and IMPACT to the impact description. Run only `npm deprecate "@foo-log-inc/cfn-rehearsal@$BAD" "$IMPACT"` and publish a fixed version. Skip pinning and tag reassignment.

Users should set GOOD to the last working version and run the commands below. Check the lockfile diff and installed version, then compare verdicts and JSON for the affected plan.

```sh
npm install --save-exact "@foo-log-inc/cfn-rehearsal@$GOOD"
npm ls @foo-log-inc/cfn-rehearsal
```

Maintainers must obtain a human decision on impact and the recovery version. Set BAD to the affected version, GOOD to the working version and IMPACT to the impact description. Deprecate the affected version, move latest and verify both changes.

```sh
npm deprecate "@foo-log-inc/cfn-rehearsal@$BAD" "$IMPACT. Use @foo-log-inc/cfn-rehearsal@$GOOD."
npm dist-tag add "@foo-log-inc/cfn-rehearsal@$GOOD" latest
npm view "@foo-log-inc/cfn-rehearsal@$BAD" deprecated
npm view @foo-log-inc/cfn-rehearsal dist-tags.latest
```

Existing lockfiles do not revert automatically. Tell users which inputs and versions are affected, how to pin the working version and which verdicts to recheck.
