import test from 'ava';

import fs from 'node:fs';
import { basename } from 'node:path';
import { globSync as glob } from 'glob';

import serialize from 'zbtk/serialize';
import { default as tools, commands } from './tools.js';
import { getCliOutput, jsonParse } from './utils.js';
import { codecFixtures } from './test/helpers/codec-fixtures.js';
import './test/helpers/fixture-keys.js';

/*
 Tests for the codec fixtures
*/

for (const { path, name, type: parseType } of codecFixtures) {
  const data = Buffer.from(fs.readFileSync(`${path}.hex`, 'utf8'), 'hex');
  const json = fs.readFileSync(`${path}.json`, 'utf8');
  const expected = jsonParse(json);
  const type = expected.$type || name.toUpperCase().replaceAll(/\d+$/g, '');
  delete expected.$type;

  test(`Parse ${name}`, t => {
    const packet = tools.parse.default(Buffer.from(data), parseType);
    t.deepEqual(packet, expected);
    t.is(tools.type.default(packet, parseType), type);
  });

  test(`Serialize ${name}`, t => {
    const encoded = serialize(jsonParse(json), parseType);
    t.deepEqual(encoded, data, 'Stored JSON must reproduce the original bytes');
    t.deepEqual(tools.parse.parse(encoded, parseType), expected, 'Encoded bytes must recover the fixture fields');

    const packet = tools.parse.parse(Buffer.from(data), parseType);
    t.deepEqual(serialize(packet, parseType), data, 'In-memory round trip');
    t.deepEqual(serialize(jsonParse(packet.toString()), parseType), data, 'JSON round trip');
  });
}

/*
 Tests for package.json
*/

test('Public entry points preserve parse exports and keep the codec internal', async t => {
  const reader = await import('zbtk/parse');
  t.deepEqual(Object.keys(reader).sort(), ['BROADCAST_PAN_ID', 'command', 'default', 'parse', 'parseZep']);
  t.is(reader.default, reader.parse);
  const writer = await import('zbtk/serialize');
  t.is(writer.default, tools.serialize.default);
  t.is(writer.serialize, tools.serialize.serialize);
  const internal = await import('zbtk/codec').then(() => null, error => error);
  t.is(internal?.code, 'ERR_PACKAGE_PATH_NOT_EXPORTED');
  t.false(Object.hasOwn(tools, 'codec'));
  t.false(commands.some(command => command.command.startsWith('codec')));
});

const packageJson = JSON.parse(fs.readFileSync('package.json', 'utf-8'));

for (const name of Object.keys(tools)) {
  test(`${name} tool exported in package.json`, t => {
    t.assert(packageJson.exports[`./${name}`], `./${name}.js`);
  });
}

/*
 Tests for README.md
*/

const readme = fs.readFileSync('README.md', 'utf-8');

// test that all tools are mentioned in the README.md
for (const name of Object.keys(tools)) {
  test(`${name} tool in README.md`, t => {
    (readme.includes(`- [\`${name}.js\`](#zbtk-${name}): `) ||
      t.fail(`${name} tool bullet-point is missing / outdated in README.md`));
    (readme.includes(`### <a id='zbtk-${name}'></a>[\`${name}.js\`](${name}.js) `) ||
      t.fail(`${name} tool header is missing / outdated in README.md`));
    t.pass();
  });
}

// test that all tool CLIs are documented & current
['', ...commands.map(module => module.command.split(' ', 2)[0])].forEach(command => {
  // running yargs in parallel with async. middleware creates a dangling promise
  test.serial(`${command} tool CLI help in README.md`, async t => {
    const output = await getCliOutput(`${command} --help`);
    readme.includes(`\`\`\`bash\n${output}\n\`\`\``) ? t.pass() : t.fail(
      `${command} tool CLI help is missing / outdated in README.md`);
  });
});

// make sure that all JavaScript examples in README.md are available in /examples
const examples = Object.fromEntries(glob('examples/*.js').map(file => [basename(file), fs.readFileSync(file, 'utf8').trim()]));
for (const match of readme.matchAll(/(?<=```(?:js|javascript)\s*\n)[\s\S]*?(?=\n\s*```)/g)) {
  const js = match[0].replaceAll(/(?<=import .*? from ')zbtk\/([^']*)/g, '../$1.js');

  // check if the example is available in /examples
  test(`Example '${js.substring(0, 30)}...' in /examples`, t => {
    const exists = Object.values(examples).some(fileJs => fileJs.includes(js));
    !exists && console.log(js);
    exists ? t.pass() : t.fail();
  });
}

// make sure all examples in examples/ run without errors
for (const file of Object.keys(examples)) {
  test(`Example ${file} works`, async t => {
    try {
      await import(`./examples/${file}`);
    } catch (err) {
      // expect ECONNREFUSED for cap.js example
      if (err?.code !== 'ECONNREFUSED') {
        throw err;
      }
    }

    t.pass();
  });
}
