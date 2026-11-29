import { parse, packetTypes } from './codec.js';
import { stdinMiddleware } from './utils.js';

export { parse as default, parse, parseZep, BROADCAST_PAN_ID } from './codec.js';

export const command = {
  command: 'parse [data]',
  desc: 'Packet Binary Parser',
  builder: yargs => stdinMiddleware(yargs
    .option('type', {
      alias: 't',
      desc: 'Type of packet to parse',
      type: 'string',
      choices: packetTypes,
      default: 'wpan'
    }), { desc: 'Data to parse' })
    .example('$0 parse --type zep 4558020113fffe0029d84f48995f78359c000a91aa000000000000000000000502003ffecb', 'Parse the given data as a ZigBee Encapsulation Protocol (ZEP) packet')
    .example('echo -n 4558020113fffe0029d84f48995f78359c000a91aa000000000000000000000502003ffecb | $0 parse --type zep', 'Parse the given data from stdin as a ZigBee Encapsulation Protocol (ZEP) packet')
    .version(false)
    .help(),
  handler: argv => {
    console.log(`${parse(argv.data, argv.type)}`);
  }
};
