import { readFile } from 'node:fs/promises';
import { serialize, packetTypes } from './codec.js';
import { jsonParse, stdinMiddleware } from './utils.js';

export { serialize as default, serialize } from './codec.js';

export const command = {
  command: 'serialize [data]',
  desc: 'Packet Binary Serializer',
  builder: yargs => stdinMiddleware(yargs
    .option('type', {
      alias: 't',
      desc: 'Type of packet to serialize',
      type: 'string',
      choices: packetTypes,
      default: 'wpan'
    })
    .option('options-file', {
      desc: 'Read serialization options from a packet JSON file',
      type: 'string'
    }), { desc: 'Packet JSON to serialize' }, jsonParse)
    .example('$0 parse --type zep < packet.hex | $0 serialize --type zep', 'Round trip a ZEP packet as hexadecimal bytes')
    .version(false)
    .help(),
  handler: async argv => {
    const options = argv.optionsFile === undefined ? {} :
        jsonParse(await readFile(argv.optionsFile, 'utf8'));
    console.log(serialize(argv.data, argv.type, options).toString('hex'));
  }
};
