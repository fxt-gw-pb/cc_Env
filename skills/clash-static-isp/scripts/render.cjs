#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const OVERLAY = path.resolve(__dirname, '../assets/overlay.js');
const MAX_BYTES = 32 * 1024 * 1024;

function read(file) {
  const value = fs.readFileSync(file, 'utf8');
  if (Buffer.byteLength(value) > MAX_BYTES) throw new Error('Input exceeds size limit');
  return value;
}

function runPrior(source, config, profileName, timeout = 1000) {
  // Every prior script has its own lexical scope. JSON strings, not host objects
  // or host functions, enter the VM. This is a compatibility boundary for trusted
  // local scripts, not a claim that Node vm can safely execute hostile code.
  const context = vm.createContext(Object.create(null), {
    codeGeneration: {strings: false, wasm: false},
    microtaskMode: 'afterEvaluate',
  });
  const script = `(function () { "use strict";
    const input = JSON.parse(${JSON.stringify(JSON.stringify(config))});
    const profileName = ${JSON.stringify(profileName || '')};
    const result = (function () { ${source}\n
      if (typeof main !== 'function') throw new Error('Prior script has no main function');
      return main(input, profileName);
    })();
    if (!result || typeof result !== 'object' || Array.isArray(result) || typeof result.then === 'function')
      throw new Error('Prior main must synchronously return a config object');
    return JSON.stringify(result);
  })()`;
  return JSON.parse(vm.runInContext(script, context, {timeout}));
}

function render(config, options, rules, priorSources = [], profileName = '') {
  let effective = config;
  for (let index = 0; index < priorSources.length; index++) {
    try { effective = runPrior(priorSources[index], effective, profileName); }
    catch (error) { throw new Error(`Prior script ${index + 1} failed (${error.name}); no output written`); }
  }
  const {applyOverlay} = require(OVERLAY);
  return applyOverlay(effective, options, rules);
}

function finalScript(options, rules, priorSources = []) {
  const source = read(OVERLAY);
  const steps = priorSources.map((prior, index) => `
    config = (function () { ${prior}\n
      if (typeof main !== 'function') throw new Error('Prior script ${index + 1} has no main');
      const result = main(config, profileName);
      if (!result || typeof result !== 'object' || typeof result.then === 'function') throw new Error('Prior main must return a config object');
      return result;
    })();`).join('\n');
  return `// clash-static-isp final overlay v1; install idempotently using the adapter manifest.\n` +
    `const clashStaticPolicyMain = (function () {\n${source}\n` +
    `const policyOptions = JSON.parse(${JSON.stringify(JSON.stringify(options))});\n` +
    `const policyRules = JSON.parse(${JSON.stringify(JSON.stringify(rules))});\n` +
    `return function (config, profileName) {\n${steps}\nreturn applyOverlay(config, policyOptions, policyRules);\n};\n})();\n` +
    `function main(config, profileName) { return clashStaticPolicyMain(config, profileName); }\n`;
}

function writePrivate(file, content) {
  fs.mkdirSync(path.dirname(path.resolve(file)), {recursive: true});
  fs.writeFileSync(file, content, {mode: 0o600});
  fs.chmodSync(file, 0o600);
}

function main(argv) {
  const args = {'prior-script': []};
  for (let index = 0; index < argv.length; index++) {
    const key = argv[index];
    if (!['--source', '--options', '--rules', '--output', '--script', '--profile-name', '--prior-script'].includes(key) || index + 1 === argv.length)
      throw new Error('Usage: render.cjs --source config.json --options options.json --rules rules.json --output effective.json [--prior-script prior.js ...] [--profile-name NAME] [--script final.js]');
    const value = argv[++index];
    if (key === '--prior-script') args['prior-script'].push(value);
    else args[key.slice(2)] = value;
  }
  for (const key of ['source', 'options', 'rules', 'output']) if (!args[key]) throw new Error('Missing --' + key);
  const config = JSON.parse(read(args.source));
  const options = JSON.parse(read(args.options));
  const rules = JSON.parse(read(args.rules));
  const priors = args['prior-script'].map(read);
  const result = render(config, options, rules, priors, args['profile-name'] || '');
  const script = args.script ? finalScript(options, rules, priors) : null;
  writePrivate(args.output, JSON.stringify(result, null, 2));
  if (args.script) writePrivate(args.script, script);
  process.stdout.write(JSON.stringify({output: args.output, script: args.script || null,
    nodes: result.proxies.length, stage: result['x-clash-static-isp'].stage}) + '\n');
}

if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch (error) {
    // JSON/parser errors can quote secrets from inputs. Only our fixed policy or
    // CLI errors are safe to report, never source values or a stack trace.
    const safe = /^(CLASH_POLICY:|Prior script |Missing --|Usage:|Input exceeds)/.test(error.message);
    process.stderr.write((safe ? error.message : 'Render failed; input contents omitted (' + error.name + ')') + '\n');
    process.exitCode = 1;
  }
}
module.exports = {render, runPrior, finalScript};
