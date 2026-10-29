import { readFile, readdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const SERVER_ROOT = join(
  ROOT,
  "apps",
  "auth-server",
  "src",
  "main",
  "java",
);
const requirePortal = createRequire(
  join(ROOT, "apps", "portal-admin", "package.json"),
);
const ts = requirePortal("typescript");

const MAPPING_ANNOTATIONS = new Set([
  "RequestMapping",
  "GetMapping",
  "PostMapping",
  "PutMapping",
  "PatchMapping",
  "DeleteMapping",
]);
const HTTP_METHODS = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
  "TRACE",
]);

function withoutComments(source) {
  let output = "";
  let index = 0;
  let quote = null;
  while (index < source.length) {
    const current = source[index];
    const next = source[index + 1];
    if (quote) {
      output += current;
      if (current === "\\") {
        output += next ?? "";
        index += 2;
        continue;
      }
      if (current === quote) quote = null;
      index++;
      continue;
    }
    if (current === '"' || current === "'") {
      quote = current;
      output += current;
      index++;
      continue;
    }
    if (current === "/" && next === "/") {
      while (index < source.length && source[index] !== "\n") {
        output += " ";
        index++;
      }
      continue;
    }
    if (current === "/" && next === "*") {
      output += "  ";
      index += 2;
      while (
        index < source.length &&
        !(source[index] === "*" && source[index + 1] === "/")
      ) {
        output += source[index] === "\n" ? "\n" : " ";
        index++;
      }
      if (index < source.length) {
        output += "  ";
        index += 2;
      }
      continue;
    }
    output += current;
    index++;
  }
  return output;
}

function balancedEnd(source, start, open, close) {
  let depth = 0;
  let quote = null;
  for (let index = start; index < source.length; index++) {
    const current = source[index];
    if (quote) {
      if (current === "\\") index++;
      else if (current === quote) quote = null;
      continue;
    }
    if (current === '"' || current === "'") quote = current;
    else if (current === open) depth++;
    else if (current === close && --depth === 0) return index;
  }
  throw new Error(
    `Anotación Java con paréntesis sin cerrar desde el carácter ${start}.`,
  );
}

function splitTopLevel(value, separator = ",") {
  const result = [];
  let start = 0;
  let depth = 0;
  let quote = null;
  for (let index = 0; index < value.length; index++) {
    const current = value[index];
    if (quote) {
      if (current === "\\") index++;
      else if (current === quote) quote = null;
      continue;
    }
    if (current === '"' || current === "'") quote = current;
    else if ("({[".includes(current)) depth++;
    else if (")}]".includes(current)) depth--;
    else if (current === separator && depth === 0) {
      result.push(value.slice(start, index).trim());
      start = index + 1;
    }
  }
  if (value.slice(start).trim()) result.push(value.slice(start).trim());
  return result;
}

function annotationCalls(source) {
  const calls = [];
  const regex =
    /@(RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping)\b/g;
  for (const match of source.matchAll(regex)) {
    let cursor = match.index + match[0].length;
    while (/\s/.test(source[cursor] ?? "")) cursor++;
    let args = "";
    let end = cursor;
    if (source[cursor] === "(") {
      end = balancedEnd(source, cursor, "(", ")");
      args = source.slice(cursor + 1, end);
      end++;
    }
    calls.push({ name: match[1], args, start: match.index, end });
  }
  return calls;
}

function stringLiterals(expression) {
  return [...expression.matchAll(/"((?:\\.|[^"\\])*)"/g)].map((match) =>
    match[1].replace(/\\([\\"'])/g, "$1"),
  );
}

function parseConstantExpressions(source) {
  const expressions = new Map();
  const regex =
    /\b(?:public|protected|private)?\s*(?:(?:static|final)\s+)*String\s+(\w+)\s*=\s*([^;]+);/g;
  for (const match of source.matchAll(regex))
    expressions.set(match[1], match[2].trim());
  const resolved = new Map();
  const resolving = new Set();
  function resolveConstant(name) {
    if (resolved.has(name)) return resolved.get(name);
    const expression = expressions.get(name);
    if (expression === undefined || resolving.has(name)) return undefined;
    resolving.add(name);
    const value = resolveExpression(expression);
    resolving.delete(name);
    if (value !== undefined) resolved.set(name, value);
    return value;
  }
  function resolveExpression(expression) {
    const terms = splitTopLevel(expression, "+");
    let output = "";
    for (const term of terms) {
      const literal = term.match(/^"((?:\\.|[^"\\])*)"$/);
      if (literal) {
        output += literal[1].replace(/\\([\\"'])/g, "$1");
        continue;
      }
      const name = term.match(/(?:^|\.)([A-Za-z_$][\w$]*)$/)?.[1];
      const value = name && resolveConstant(name);
      if (value === undefined) return undefined;
      output += value;
    }
    return output;
  }
  return { resolveConstant, resolveExpression };
}

function annotationAttributes(args) {
  const result = new Map();
  const positional = [];
  for (const item of splitTopLevel(args)) {
    const named = item.match(/^([A-Za-z_$][\w$]*)\s*=\s*([\s\S]*)$/);
    if (named) result.set(named[1], named[2].trim());
    else positional.push(item);
  }
  return { result, positional };
}

function resolvePathValues(call, constants) {
  const { result: attributes, positional } = annotationAttributes(call.args);
  const pathExpression =
    attributes.get("path") ?? attributes.get("value") ?? positional.join(",");
  if (!pathExpression) return [""];
  const values =
    pathExpression.trim().startsWith("{") && pathExpression.trim().endsWith("}")
      ? splitTopLevel(pathExpression.trim().slice(1, -1))
      : [pathExpression];
  return values.map((expression) => {
    const resolved = constants.resolveExpression(expression);
    if (resolved === undefined)
      throw new Error(
        `No se puede resolver path de @${call.name}: ${expression}`,
      );
    return resolved;
  });
}

function valuesForAttribute(expression) {
  if (!expression) return [];
  const literals = stringLiterals(expression);
  if (literals.length) return literals;
  return [expression.trim()];
}

function normalizePath(prefix, suffix) {
  const combined = `${prefix.replace(/\/+$/, "")}/${suffix.replace(/^\/+/, "")}`;
  return `/${combined.split("/").filter(Boolean).join("/")}`;
}

function lineAt(source, offset) {
  return source.slice(0, offset).split("\n").length;
}

function methodsFor(call) {
  const fixed = {
    GetMapping: ["GET"],
    PostMapping: ["POST"],
    PutMapping: ["PUT"],
    PatchMapping: ["PATCH"],
    DeleteMapping: ["DELETE"],
  }[call.name];
  if (fixed) return fixed;
  const { result: attributes } = annotationAttributes(call.args);
  const methodExpression = attributes.get("method");
  if (!methodExpression) return ["ANY"];
  const found = [
    ...methodExpression.matchAll(
      /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b/g,
    ),
  ].map((match) => match[1]);
  if (!found.length)
    throw new Error(
      `No se pueden resolver los métodos de @RequestMapping: ${methodExpression}`,
    );
  return [...new Set(found)];
}

function mappingConstraints(call) {
  const { result: attributes } = annotationAttributes(call.args);
  const constraints = {};
  for (const key of ["params", "headers", "consumes", "produces"]) {
    const values = valuesForAttribute(attributes.get(key));
    if (values.length) constraints[key] = values;
  }
  return constraints;
}

async function javaFiles(root, predicate = (name) => name.endsWith(".java")) {
  const output = [];
  for (const entry of await readdir(root, { withFileTypes: true })) {
    const path = join(root, entry.name);
    if (entry.isDirectory()) output.push(...(await javaFiles(path, predicate)));
    else if (entry.isFile() && predicate(entry.name)) output.push(path);
  }
  return output;
}

export async function extractSpringMappings() {
  const controllerRoots = [
    join(SERVER_ROOT, "es", "construk", "authserver", "controller"),
    join(SERVER_ROOT, "es", "construk", "authserver", "bff"),
  ];
  const allFiles = await Promise.all(
    controllerRoots.map((root) =>
      javaFiles(root, (name) => name.endsWith("Controller.java")),
    ),
  );
  const filePaths = allFiles.flat().sort();
  const sourceByPath = new Map(
    await Promise.all(
      filePaths.map(async (path) => [path, await readFile(path, "utf8")]),
    ),
  );
  const packageSources = await javaFiles(
    join(SERVER_ROOT, "es", "construk", "authserver"),
  );
  const constants = parseConstantExpressions(
    await Promise.all(
      packageSources.map((path) => readFile(path, "utf8")),
    ).then((sources) => sources.join("\n")),
  );
  const endpoints = [];
  for (const [path, originalSource] of sourceByPath) {
    const source = withoutComments(originalSource);
    const classMatch = /\bclass\s+(\w+)/.exec(source);
    if (!classMatch)
      throw new Error(
        `No se encuentra la clase de controller en ${relative(ROOT, path)}.`,
      );
    const className = classMatch[1];
    const calls = annotationCalls(source);
    const classRequestMapping = calls
      .filter(
        (call) =>
          call.name === "RequestMapping" && call.start < classMatch.index,
      )
      .at(-1);
    const classPrefixes = classRequestMapping
      ? resolvePathValues(classRequestMapping, constants)
      : [""];
    const methodCalls = calls.filter((call) => call.start > classMatch.index);
    for (const call of methodCalls) {
      const methods = methodsFor(call);
      const paths = resolvePathValues(call, constants);
      const constraints = mappingConstraints(call);
      for (const prefix of classPrefixes) {
        for (const suffix of paths) {
          for (const method of methods) {
            endpoints.push({
              method,
              path: normalizePath(prefix, suffix),
              controller: className,
              source: relative(ROOT, path).replaceAll("\\", "/"),
              line: lineAt(source, call.start),
              ...constraints,
            });
          }
        }
      }
    }
  }
  endpoints.sort(
    (a, b) =>
      a.source.localeCompare(b.source) ||
      a.line - b.line ||
      a.method.localeCompare(b.method) ||
      a.path.localeCompare(b.path),
  );
  return {
    controllers: [...sourceByPath.keys()].map((path) => ({
      name: /([^/\\]+)\.java$/.exec(path)[1],
      source: relative(ROOT, path).replaceAll("\\", "/"),
    })),
    endpoints,
    sourceByPath,
  };
}

export function endpointKey(endpoint) {
  return JSON.stringify([
    endpoint.controller,
    endpoint.method,
    endpoint.path,
    endpoint.params ?? [],
    endpoint.headers ?? [],
    endpoint.consumes ?? [],
    endpoint.produces ?? [],
  ]);
}

function portalSecurityPathVariants(parsed) {
  const scopeDeclaration = parsed.statements.find(
    (statement) =>
      ts.isTypeAliasDeclaration(statement) &&
      statement.name.text === "SessionSecurityScope",
  );
  const scopeNode = scopeDeclaration?.type;
  const scopes =
    scopeNode && ts.isUnionTypeNode(scopeNode)
      ? scopeNode.types
          .filter(ts.isLiteralTypeNode)
          .map((type) => type.literal.text)
      : scopeNode && ts.isLiteralTypeNode(scopeNode)
        ? [scopeNode.literal.text]
        : [];
  const helper = parsed.statements.find(
    (statement) =>
      ts.isFunctionDeclaration(statement) &&
      statement.name?.text === "sessionSecurityPath",
  );
  if (!scopes.length || !helper?.body)
    throw new Error("No se puede evaluar estáticamente sessionSecurityPath.");
  const baseVariable = helper.body.statements
    .filter(ts.isVariableStatement)
    .flatMap((statement) => statement.declarationList.declarations)
    .find(
      (declaration) =>
        ts.isIdentifier(declaration.name) && declaration.name.text === "base",
    );
  const returnStatement = helper.body.statements.find(ts.isReturnStatement);
  if (
    !baseVariable?.initializer ||
    !ts.isStringLiteralLike(baseVariable.initializer) ||
    !returnStatement?.expression
  )
    throw new Error(
      "sessionSecurityPath debe conservar un base literal y una expresión de retorno comprobable.",
    );

  function evaluate(node, environment) {
    if (ts.isParenthesizedExpression(node))
      return evaluate(node.expression, environment);
    if (
      ts.isStringLiteralLike(node) ||
      ts.isNoSubstitutionTemplateLiteral(node)
    )
      return [node.text];
    if (ts.isIdentifier(node) && environment.has(node.text))
      return [environment.get(node.text)];
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "encodeURIComponent"
    )
      return ["{}"];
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
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.PlusToken
    )
      return evaluate(node.left, environment).flatMap((left) =>
        evaluate(node.right, environment).map((right) => `${left}${right}`),
      );
    if (ts.isConditionalExpression(node)) {
      const condition = node.condition;
      if (
        !ts.isBinaryExpression(condition) ||
        condition.operatorToken.kind !== ts.SyntaxKind.EqualsEqualsEqualsToken
      )
        throw new Error("Condición no comprobable en sessionSecurityPath.");
      const left = evaluate(condition.left, environment);
      const right = evaluate(condition.right, environment);
      if (left.length !== 1 || right.length !== 1)
        throw new Error("Comparación no comprobable en sessionSecurityPath.");
      return evaluate(
        left[0] === right[0] ? node.whenTrue : node.whenFalse,
        environment,
      );
    }
    throw new Error(
      `Expresión no comprobable en sessionSecurityPath: ${node.getText(parsed)}.`,
    );
  }

  return [
    ...new Set(
      scopes.flatMap((scope) =>
        evaluate(
          returnStatement.expression,
          new Map([
            ["scope", scope],
            ["base", baseVariable.initializer.text],
          ]),
        ),
      ),
    ),
  ];
}

export async function extractPortalApiCalls(
  servicePath = "apps/portal-admin/src/app/services/admin-api.service.ts",
) {
  const source = await readFile(resolve(ROOT, servicePath), "utf8");
  const parsed = ts.createSourceFile(
    servicePath,
    source,
    ts.ScriptTarget.Latest,
    true,
  );
  const securityPaths = portalSecurityPathVariants(parsed);
  const calls = [];
  function visit(node) {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression)
    ) {
      const methodAccess = node.expression;
      const receiver = methodAccess.expression;
      if (
        ts.isPropertyAccessExpression(receiver) &&
        receiver.expression.kind === ts.SyntaxKind.ThisKeyword &&
        receiver.name.text === "http" &&
        ["get", "post", "put", "delete", "patch"].includes(
          methodAccess.name.text,
        )
      ) {
        const argument = node.arguments[0];
        let paths;
        if (
          argument &&
          (ts.isStringLiteral(argument) ||
            ts.isNoSubstitutionTemplateLiteral(argument))
        )
          paths = [argument.text];
        else if (argument && ts.isTemplateExpression(argument))
          paths = [
            argument.head.text +
              argument.templateSpans
                .map((span) => "{}" + span.literal.text)
                .join(""),
          ];
        else if (
          argument &&
          ts.isCallExpression(argument) &&
          ts.isIdentifier(argument.expression) &&
          argument.expression.text === "sessionSecurityPath"
        )
          paths = securityPaths;
        else
          throw new Error(
            `Ruta API no comprobable estáticamente: ${node.getText(parsed)}.`,
          );
        for (const path of paths)
          calls.push({
            method: methodAccess.name.text.toUpperCase(),
            path: `/admin${path}`.replace(/\{[^}]+\}/g, "{}"),
          });
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(parsed);
  return calls;
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const { controllers, endpoints } = await extractSpringMappings();
  console.log(
    `${controllers.length} controllers, ${endpoints.length} mappings`,
  );
  for (const endpoint of endpoints) {
    console.log(
      `${endpoint.method.padEnd(7)} ${endpoint.path.padEnd(80)} ${endpoint.controller.padEnd(34)} ${endpoint.params ? JSON.stringify(endpoint.params) : ""}`,
    );
  }
}
