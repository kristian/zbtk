import test from 'ava';

import { jsonParse, jsonStringify } from 'zbtk/utils';

test('JSON byte views, empty buffers and numeric tags are reversible', t => {
  const values = [new Uint8Array([8, 7, 6]).subarray(1), Buffer.alloc(0), -2n, NaN, -0, Infinity, -Infinity];
  const json = jsonStringify(values);
  t.deepEqual(jsonParse(json), [Buffer.from([7, 6]), ...values.slice(1)]);
  t.true(Buffer.isBuffer(values[1]));
  t.deepEqual(jsonParse('{"$hex":"abcd","description":"bytes"}'), Buffer.from('abcd', 'hex'));
  t.throws(() => jsonParse('{"$hex":"a"}'));
  t.throws(() => jsonParse('{"$bigint":9007199254740992}'));
});
