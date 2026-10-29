import ts from 'typescript';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { extractSpringMappings } from '../../../scripts/capability-catalog.mjs';

// Check static API method/path pairs against the actual server controller mappings.
// Permission assertions are covered by browser and server tests, not inferred from URL names.
const server = resolve(process.argv[2] ?? '../auth-server');
const { endpoints: springEndpoints } = await extractSpringMappings();
const mappings = springEndpoints
  .filter((endpoint) => endpoint.path.startsWith('/admin/'))
  .map((endpoint) => ({
    method: endpoint.method,
    path: endpoint.path.replace(/\{[^}]+\}/g, '{}'),
  }));
const source = readFileSync('src/app/services/admin-api.service.ts', 'utf8');
let checked = 0;
const parsed = ts.createSourceFile('admin-api.service.ts', source, ts.ScriptTarget.Latest, true);
function sessionSecurityPaths() {
  const scopeDeclaration = parsed.statements.find(
    (statement) =>
      ts.isTypeAliasDeclaration(statement) && statement.name.text === 'SessionSecurityScope',
  );
  const scopeType = scopeDeclaration?.type;
  const scopes =
    scopeType && ts.isUnionTypeNode(scopeType)
      ? scopeType.types.filter(ts.isLiteralTypeNode).map((type) => type.literal.text)
      : scopeType && ts.isLiteralTypeNode(scopeType)
        ? [scopeType.literal.text]
        : [];
  const helper = parsed.statements.find(
    (statement) =>
      ts.isFunctionDeclaration(statement) && statement.name?.text === 'sessionSecurityPath',
  );
  if (!scopes.length || !helper?.body)
    throw new Error(
      'No se pueden derivar las rutas del helper sessionSecurityPath desde su tipo y su cuerpo.',
    );
  const baseDeclaration = helper.body.statements.find(
    (statement) =>
      ts.isVariableStatement(statement) &&
      statement.declarationList.declarations.some(
        (declaration) => ts.isIdentifier(declaration.name) && declaration.name.text === 'base',
      ),
  );
  const baseVariable = baseDeclaration?.declarationList.declarations.find(
    (declaration) => ts.isIdentifier(declaration.name) && declaration.name.text === 'base',
  );
  if (!baseVariable?.initializer || !ts.isStringLiteralLike(baseVariable.initializer))
    throw new Error(
      'sessionSecurityPath debe definir base como literal estático para comprobar el contrato.',
    );
  const returnStatement = helper.body.statements.find(ts.isReturnStatement);
  if (!returnStatement?.expression)
    throw new Error('sessionSecurityPath debe devolver una expresión comprobable.');

  function evaluate(node, environment) {
    if (ts.isParenthesizedExpression(node)) return evaluate(node.expression, environment);
    if (ts.isStringLiteralLike(node) || ts.isNoSubstitutionTemplateLiteral(node))
      return [node.text];
    if (ts.isIdentifier(node) && environment.has(node.text)) return [environment.get(node.text)];
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'encodeURIComponent'
    )
      return ['{}'];
    if (ts.isTemplateExpression(node)) {
      let values = [node.head.text];
      for (const span of node.templateSpans) {
        const parts = evaluate(span.expression, environment);
        values = values.flatMap((prefix) =>
          parts.map((part) => `${prefix}${part}${span.literal.text}`),
        );
      }
      return values;
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return evaluate(node.left, environment).flatMap((left) =>
        evaluate(node.right, environment).map((right) => `${left}${right}`),
      );
    }
    if (ts.isConditionalExpression(node)) {
      const condition = node.condition;
      if (
        !ts.isBinaryExpression(condition) ||
        condition.operatorToken.kind !== ts.SyntaxKind.EqualsEqualsEqualsToken
      )
        throw new Error('Condición dinámica no soportada en sessionSecurityPath.');
      const left = evaluate(condition.left, environment);
      const right = evaluate(condition.right, environment);
      if (left.length !== 1 || right.length !== 1)
        throw new Error('Comparación dinámica en sessionSecurityPath.');
      return evaluate(left[0] === right[0] ? node.whenTrue : node.whenFalse, environment);
    }
    throw new Error(`Expresión no comprobable en sessionSecurityPath: ${node.getText(parsed)}.`);
  }

  return [
    ...new Set(
      scopes.flatMap((scope) =>
        evaluate(
          returnStatement.expression,
          new Map([
            ['scope', scope],
            ['base', baseVariable.initializer.text],
          ]),
        ),
      ),
    ),
  ];
}
const securityPathVariants = sessionSecurityPaths();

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
      let paths;
      if (
        argument &&
        (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument))
      )
        paths = [argument.text];
      else if (argument && ts.isTemplateExpression(argument))
        paths = [
          argument.head.text +
            argument.templateSpans.map((span) => '{}' + span.literal.text).join(''),
        ];
      else if (
        argument &&
        ts.isCallExpression(argument) &&
        ts.isIdentifier(argument.expression) &&
        argument.expression.text === 'sessionSecurityPath'
      )
        paths = securityPathVariants;
      else throw new Error(`Ruta HTTP no comprobable estáticamente: ${node.getText(parsed)}`);
      for (const path of paths) {
        const adminPath = '/admin' + path;
        if (!mappings.some((entry) => entry.method === method && entry.path === adminPath))
          throw new Error(`API sin contrato: ${method} ${adminPath}`);
        checked++;
      }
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
