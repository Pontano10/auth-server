import ts from 'typescript';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';

// Check static API method/path pairs against the actual server controller mappings.
// Permission assertions are covered by browser and server tests, not inferred from URL names.
const server = resolve(process.argv[2] ?? '../auth-server');
const controllerRoot = resolve(server, 'src/main/java/es/construk/authserver/controller');
const mappings = [];
for (const name of readdirSync(controllerRoot).filter((value) => /Controller\.java$/.test(value))) {
  const source = readFileSync(resolve(controllerRoot, name), 'utf8');
  const prefix = source.match(/@RequestMapping\("([^"\n]+)"\)/)?.[1];
  if (!prefix?.startsWith('/admin')) continue;
  for (const match of source.matchAll(
    /@(Get|Post|Put|Delete)Mapping\(\s*(?:(?:path|value)\s*=\s*)?"([^"\n]+)"/g,
  )) {
    mappings.push({
      method: match[1].toUpperCase(),
      path: (prefix + match[2]).replace(/\{[^}]+\}/g, '{}'),
    });
  }
}
const source = readFileSync('src/app/services/admin-api.service.ts', 'utf8');
let checked = 0;
const parsed = ts.createSourceFile('admin-api.service.ts', source, ts.ScriptTarget.Latest, true);
function visit(node) {
  if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
    const call = node.expression;
    const receiver = call.expression;
    if (
      ts.isPropertyAccessExpression(receiver) &&
      receiver.expression.kind === ts.SyntaxKind.ThisKeyword &&
      receiver.name.text === 'http' &&
      ['get', 'post', 'put', 'delete'].includes(call.name.text)
    ) {
      const method = call.name.text.toUpperCase();
      const argument = node.arguments[0];
      let path;
      if (
        argument &&
        (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument))
      )
        path = argument.text;
      else if (argument && ts.isTemplateExpression(argument))
        path =
          argument.head.text +
          argument.templateSpans.map((span) => '{}' + span.literal.text).join('');
      else throw new Error(`Ruta HTTP no comprobable estáticamente: ${node.getText(parsed)}`);
      path = '/admin' + path;
      if (!mappings.some((entry) => entry.method === method && entry.path === path))
        throw new Error(`API sin contrato: ${method} ${path}`);
      checked++;
    }
  }
  ts.forEachChild(node, visit);
}
visit(parsed);
if (checked < 50) throw new Error('La comprobación no ha encontrado suficientes endpoints.');
console.log(`${checked} endpoints coinciden con auth-server.`);

// The security view consumes these records directly. A renamed/omitted response field
// must fail the contract check even when the HTTP method and URL still match.
for (const type of [
  'SessionResponse',
  'OpSessionResponse',
  'SessionRevocationResponse',
  'PagedResponse',
]) {
  const java = readFileSync(
    resolve(server, `src/main/java/es/construk/authserver/data/response/${type}.java`),
    'utf8',
  );
  const fields = (
    java.match(new RegExp(`public record ${type}(?:<[^>]+>)?\\s*\\(([^)]*)\\)`, 's'))?.[1] ?? ''
  )
    .split(',')
    .map((field) => field.trim().split(/\s+/).at(-1))
    .sort();
  const ts = source.match(new RegExp(`export type ${type}(?:<T>)? = \\{([^}]+)\\}`, 's'))?.[1];
  const clientFields = [...(ts ?? '').matchAll(/^\s*(\w+)\??:/gm)].map((match) => match[1]).sort();
  if (JSON.stringify(fields) !== JSON.stringify(clientFields))
    throw new Error(`Campos incompatibles: ${type}`);
}
console.log('4 contratos de respuesta de sesiones coinciden.');
