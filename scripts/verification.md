# Rehearsal checks

Run these commands from the checkout after installing the locked dependencies,
generating the CLI bindings and building with the project's Node.js version.
All inputs and AWS replies are local fixtures.

## Request budget and timing

The ordinary engine tests check logical requests at the connection boundary.
The SDK handles retries below this boundary. Each rehearsal adds one distinct
log group to each existing empty stack in one step, with one execution role,
one inline policy and one schema. With single-page replies and no exports
or SSM inputs, expect three stack reads and two simulations per stack, plus
six shared requests. Other cases exercise multiple roles and managed policies,
pagination, invalid batches, SSM batching and registry concurrency.

For timing only, run:

```sh
mkdir -p build
REHEARSAL_TIMING=1 node --test --test-name-pattern='bound logical requests' test/engine.test.mjs
```

Each build/timing-S.json records ten samples after one warm-up. Times are in
milliseconds. The trace contains [operation, start, end] relative to the start
of the run. Non-waiting time subtracts the union of all simulated waits from
elapsed time. It includes scheduling overhead and is not a CPU measurement.

Baseline for version 0.1.0 (91a8833, Linux, Node.js 24.24.0, 5 ms delay per
request). Compare medians and ranges under the same conditions. CI checks request counts,
concurrency and batching. Timing is recorded manually.

| Stacks | Calls | Elapsed median (min–max) | Non-waiting median (min–max) |
| ---: | ---: | ---: | ---: |
| 1 | 11 | 78.21 (53.11–110.75) | 1.67 (1.33–1.85) |
| 5 | 31 | 71.72 (52.05–106.52) | 1.75 (1.28–2.17) |
| 20 | 106 | 81.91 (68.25–101.56) | 2.85 (2.36–4.14) |
| 40 | 206 | 72.29 (47.73–118.69) | 4.13 (3.61–5.70) |

## Manual mutation testing

Use a zero-context diff for a pull request, or run all modules once before
a release. Run after rebuilding. The diff command uses the merge base and
includes committed changes only.

```sh
mkdir -p build
git diff -U0 origin/main...HEAD -- src | node scripts/mutate.mjs --diff > build/survivors.jsonl
node scripts/mutate.mjs > build/survivors.jsonl
```

To focus on individual modules, pass their names, for example
`node scripts/mutate.mjs changes data-loss`. The runner uses TypeScript's
source map to select emitted operations by their original source lines.
It flips strict equality, comparison boundaries, logical operators and boolean
literals, and forces each if condition to true and false separately. Each child
loads a single mutation in memory. The original build remains unchanged.
It does not force ternary conditions or mutate `??`, `?.`, numeric literals or string literals.

The runner checks the unmodified suites first. A failing test detects the
mutation. A timeout or process error requires investigation and is reported
separately. Standard error contains the module counts and summary. Standard
output contains one JSON record per unclassified survivor with the source file, line,
original expression, substitution and identifier. A nonzero status indicates
an unclassified survivor, an execution error, or a stale equivalence reason.
When all modules are selected, the runner writes stale identifiers to
standard error. An identifier is stale if a test now detects the mutation or
the expression no longer occurs. Partial selections and `--diff` skip this check.

For each survivor, add a distinguishing assertion, remove unnecessary logic
or document why the result cannot change in scripts/equivalent.json. Use the
exact identifier from the report. The identifier includes the module, expression,
mutation and occurrence, so moving a line alone does not create a new finding.
Check repeated expressions again when their order changes. Never classify an
untested behavior as equivalent. Attach the survivor report and dispositions
to the pull request.

## Verify the npm package on Linux

Use two clean checkouts of the same commit in separate Linux environments with
the same Node.js and npm versions. Set `umask 022` in both shells before installation
and building so that file modes in the archives agree. Install the locked dependencies
with `npm ci --ignore-scripts`, then run `npm run generate` and `npm run build`.
In the first checkout run:

```sh
node scripts/check-package.mjs
```

The check compares the tarball inventory with the exact paths in `files` plus
npm's automatic package.json, README and LICENSE. It writes the tarball and a
CycloneDX SBOM based on the production lock entries to build/. npm 11.21.3
can omit yaml with `--omit=dev` because development tools also depend on it.
The check supplies the production entries to `npm sbom --package-lock-only`
in a temporary directory named after the package. The SBOM describes the
locked build, not the dependency versions a consumer may resolve later.

In the second checkout run `node scripts/check-package.mjs /path/to/first.tgz`.
It compares the complete archive bytes. SBOM generation timestamps and serial
numbers are not part of the tarball.

Install the first tarball in an empty directory outside both checkouts.
Set ROOT to the absolute path of the first checkout and TARBALL to the
absolute path of its tarball. The fixture uses local replies for all AWS calls.

```sh
consumer=$(mktemp -d)
cd "$consumer" || exit 1
npm init -y
npm install --ignore-scripts "$TARBALL" typescript@5.9.3 @types/node@24.10.1
cp "$ROOT/scripts/package-consumer.mts" "$ROOT/scripts/package-aws.mts" .
node_modules/.bin/tsc --allowImportingTsExtensions --noEmit --strict --module NodeNext --target es2023 package-consumer.mts
node package-consumer.mts
```

The single stack passes. The example rollout is blocked by the duplicate log
group name, including on snapshot replay. The empty stack has no comparable
resources, so the drift result is indeterminate.
