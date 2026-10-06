#!/usr/bin/env node
// Offline approximation of the reviewed Verge 2.5.5 extension pipeline.
// Never use this approximation instead of a final live runtime audit.
'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const context = vm.createContext(Object.create(null), {codeGeneration: {strings: false, wasm: false}});
// Enter through JSON strings, not host objects/functions accessible to user scripts.
vm.runInContext('var config = JSON.parse(' + JSON.stringify(JSON.stringify(input.source)) + ');', context);
for (const script of input.scripts || []) {
  const name = JSON.stringify(input.profile_name || '');
  vm.runInContext('config = (() => {\n' + script + '\n; if(typeof main!=="function") throw Error("Missing main"); return main(config,' + name + '); })();', context, {timeout: 1500});
}
const result = vm.runInContext('JSON.stringify(config)', context, {timeout: 1500});
if (!result || result === 'null') throw Error('Extension did not return a config object');
fs.writeFileSync(process.argv[3], result, {mode: 0o600, flag: 'wx'});
