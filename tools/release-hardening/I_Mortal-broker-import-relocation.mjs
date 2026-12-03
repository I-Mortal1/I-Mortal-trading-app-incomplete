const imports = new Map([
 ['src/official-cli-market.mjs', ["import pins from '../../exchange-cli-tools/tool-pins.json' with {type:'json'};", 'tool-pins.json']],
 ['src/session-swap-preflight.mjs', ["import {inspectDexSessionDeployment} from '../../wallet-contracts/custody/dex-session-deployment.mjs';", 'dex-session-deployment.mjs']],
]);

export function relocateBrokerImport(relative, source) {
 const entry = imports.get(relative);
 if (!entry) return source;
 const [statement, dependency] = entry;
 const lines = source.split(/(\r?\n)/);
 const index = lines.indexOf(statement);
 if (index < 0 || lines.lastIndexOf(statement) !== index) throw Error('BROKER_DEPENDENCY_IMPORT_MISMATCH');
 lines[index] = statement.replace(/'\.\.\/\.\.\/[^']+'/, "'./dependencies/" + dependency + "'");
 return lines.join('');
}

export const brokerImporters = Object.freeze([...imports.keys()]);
