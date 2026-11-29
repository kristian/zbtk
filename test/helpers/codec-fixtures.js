import { basename, dirname } from 'node:path';
import { globSync } from 'glob';

// Discover both halves so that a missing .hex or .json file fails the suite.
const files = globSync('test/parse/*/*.{hex,json}');
const paths = new Set(files.map(file => file.replace(/\.(?:hex|json)$/, '')));

export const codecFixtures = Array.from(paths, path => ({
  path,
  name: basename(path),
  type: basename(dirname(path))
}));
