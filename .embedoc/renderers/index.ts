import { generateMarkdown, normalizeContract, resolveRefs, parseContractFile } from 'cli-contracts';
import { readFileSync } from 'node:fs';
import { defineEmbed } from 'embedoc';
import { parseAllDocuments } from 'yaml';

// @implements DI-073
const read = (file: string) => readFileSync(file, 'utf8').trimEnd();
// @implements DI-073
const block = (language: string, value: string) => ['```' + language, value, '```'].join('\n');
// @implements DI-073
const records = (name: string) =>
  parseAllDocuments(read('spec/' + name + '.yaml')).map(doc => doc.toJS());

// @implements DI-073
const spec = defineEmbed({
  async render({ params }) {
    const { section } = params;
    if (section === 'workflow') return {content: block('yaml', read('examples/rehearsal.yaml'))};
    if(section==='data-loss'){
      const upstream=JSON.parse(read('src/StatefulResources.json')).ResourceTypes;
      const additions=JSON.parse(read('src/stateful-additions.json'));
      const types=Object.keys({...upstream,...additions}).filter(type=>type!=='AWS::CloudFormation::Stack').sort();
      const rows=types.map(type=>{
        const operations=Object.keys(additions[type]?.operations??{delete:true,replace:true});
        return '| '+type.split('::')[1]+' | `'+type+'` | '+operations.join(', ')+' |';
      });
      return {content:['| Service | Resource type | Operations |','|---|---|---|',...rows].join('\n')};
    }
    if (section === "application") return {content: [records("design").find(r=>r.id==="DI-078").statement.trimEnd(),
      "`examples/application.yaml`",block("yaml",read("examples/application.yaml")),
      "`examples/worker.ts`",block("ts",read("examples/worker.ts"))].join("\n\n")};
    if (section === 'outputs') return { content: records('design').find(rule => rule.id === 'DI-077').statement };
    if (section === 'rules') {
      const rules = records('design');
      const content = records('requirements').map(req => {
        const entries = rules.filter(rule => rule.satisfiesTargets.includes(req.id));
        return ['## ' + req.name, req.description, ...entries.map(rule =>
          '### ' + rule.title + '\n\n' + rule.statement
        )].join('\n\n');
      }).join('\n\n');
      return { content };
    }
    if (section === "output") return { content: block("text", read("examples/output.txt")) };
    if (section === 'policy') {
      return { content: block('json', read('examples/ci-policy.json')) };
    }
    if (section === 'preview') return {content: records('overview')[0].preview.replaceAll('{version}', JSON.parse(read('package.json')).version)};
    if (section === 'features' || section === 'comparison') {
      const {features, limitations, columns, validation, rows} = records('overview')[0];
      if (section === 'features') {
        const bullets = (items: string[]) => items.map(text => '- ' + text).join('\n');
        return {content: [
          bullets(features.map(item => item.text)),
          '## What it does not do',
          bullets(limitations)
        ].join('\n\n')};
      }
      const labels = columns.map(({name, ref, note}) =>
        ref ? '[' + name + '][' + ref + ']' + (note ? ' ' + note : '') : name);
      const sources = columns.filter(column => column.ref)
        .map(({ref, url}) => '[' + ref + ']: ' + url);
      return {content: [
        '| | ' + labels.join(' | ') + ' |',
        '|---|' + ':-:|'.repeat(columns.length),
        ...rows.map(row => '| ' + row.join(' | ') + ' |'),
        '',
        '¹ Includes [pre-deployment validation][pv]. `cdk diff` creates a change set by default. ² `cdk drift` uses the same operation.',
        '',
        'Use them together: lint the template, rehearse the rollout, then deploy.',
        '',
        ...sources,
        '[pv]: ' + validation
      ].join('\n')};
    }
    const contract = await parseContractFile('contracts/cli-contract.yaml');
    if (section === 'acceptedDrift') {
      const file='examples/accepted-drift.yaml';
      return {content:[contract.components.schemas.Plan.properties.acceptedDrift.description,
        '`'+file+'`',block('yaml',read(file))].join('\n\n')};
    }
    if (section === 'cli') {
      const context = await normalizeContract(resolveRefs(contract));
      return { content: await generateMarkdown(context, { includeToc: false }) };
    }
    const { run, snapshot } = contract.command_sets['cfn-rehearsal'].commands;
    if (section === 'intro') return {content: '**' + contract.info.description + '**'};
    if (section === 'try') {
      const command = (name: string) => block('sh', run.examples!.find(item => item.name === name)!.command!);
      const plan = 'examples/rollout.yaml';
      return {content: [
        'Check one stack. No plan file is needed.',
        command('single'),
        'Rehearse several steps with a plan.',
        block('yaml', '# ' + plan + '\n' + read(plan)),
        command('rollout'),
        block('text', read('examples/output.txt')),
        'Check that deployed stacks still match their templates.',
        block('sh', read('examples/drift.sh'))
      ].join('\n\n')};
    }
    if (section === 'results') {
      const codeFor = (result: string) => {
        const entry = Object.entries(run.exits).find(([, exit]) =>
          Array.isArray(exit['x-results']) && exit['x-results'].includes(result));
        if (!entry) throw new Error('Missing exit code for ' + result);
        return entry[0];
      };
      return {content: [
        '| Result | Meaning | Exit code |',
        '|---|---|:-:|',
        '| `PASS` | No problem found in the checks it covers. Review any `Unchecked` lines | ' + codeFor('PASS') + ' |',
        '| `INDETERMINATE` | Something could not be decided. Read the warnings | ' + codeFor('INDETERMINATE') + ' |',
        '| `BLOCKED` | At least one step would fail, or drift was found | ' + codeFor('BLOCKED') + ' |',
        '',
        'Invalid arguments return ' + codeFor('INVALID_ARGUMENTS') + '.'
      ].join('\n')};
    }
    const option = (name: string) => {
      const opt = run.options!.find(item => item.name === name)!;
      return '`--' + opt.name + ' ' + opt.value_name + '` ' + opt.description;
    };
    if (section === 'single' || section === 'rollout') {
      const example = run.examples!.find(item => item.name === section)!;
      const single = section === 'single';
      const file = single ? 'examples/app.yaml' : 'examples/rollout.yaml';
      return { content: [
        example.description,
        block('sh', example.command!),
        single ? option('role') : run.arguments!.find(arg => arg.name === 'plan')!.description,
        '`' + file + '`',
        block('yaml', read(file))
      ].join('\n\n') };
    }
    if (section === 'snapshot') {
      return { content: option('snapshot') + ' ' + snapshot.description };
    }
    if (section === 'exits') {
      const exits = Object.entries(run.exits).map(([code, exit]) =>
        '- `' + code + '` ' + exit.description).join('\n');
      const duration = contract.components!.schemas!.Result.properties!.durationMs;
      return { content: [option('json'), '`durationMs` ' + duration.description, exits].join('\n\n') };
    }
    return { content: contract.info.description };
  }
});

// @implements DI-073
export const embeds = { spec };
