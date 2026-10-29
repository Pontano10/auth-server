#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ROOT,
  endpointKey,
  extractPortalApiCalls,
  extractSpringMappings,
} from "./capability-catalog.mjs";

const CATALOG_PATH = resolve(ROOT, "docs/capabilities.json");
const SUPPORTED_COVERAGE = new Set([
  "infrastructure",
  "portal",
  "partial",
  "hosted-and-api",
  "hosted-flow",
  "api-only",
]);

function fail(message) {
  throw new Error(message);
}

async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"));
}

function unique(items) {
  return new Set(items).size === items.length;
}

function endpointForCatalog(endpoint, capability) {
  const result = {
    method: endpoint.method,
    path: endpoint.path,
    controller: endpoint.controller,
    capability,
  };
  for (const key of ["params", "headers", "consumes", "produces"]) {
    if (endpoint[key]) result[key] = endpoint[key];
  }
  return result;
}

async function refreshCatalog(catalog, controllers, endpoints) {
  const capabilityByController = new Map();
  for (const capability of catalog.capabilities) {
    for (const controller of capability.controllers ?? []) {
      if (capabilityByController.has(controller))
        fail(`Controller repetido en el catálogo: ${controller}.`);
      capabilityByController.set(controller, capability.id);
    }
  }
  const missing = controllers
    .map(({ name }) => name)
    .filter((name) => !capabilityByController.has(name));
  const stale = [...capabilityByController.keys()].filter(
    (name) => !controllers.some((controller) => controller.name === name),
  );
  if (missing.length || stale.length)
    fail(
      `No se puede refrescar: controladores sin capacidad=${missing.join(", ") || "ninguno"}; referencias obsoletas=${stale.join(", ") || "ninguna"}.`,
    );
  catalog.endpoints = endpoints.map((endpoint) =>
    endpointForCatalog(
      endpoint,
      capabilityByController.get(endpoint.controller),
    ),
  );
  await writeFile(
    CATALOG_PATH,
    `${JSON.stringify(catalog, null, 2)}\n`,
    "utf8",
  );
  console.log(
    `Catálogo actualizado con ${controllers.length} controladores y ${endpoints.length} mappings Spring.`,
  );
}

function routeRecords(source) {
  const records = [];
  const pattern = /\bpath\s*:\s*(['"])([^'"]*)\1/g;
  const matches = [...source.matchAll(pattern)];
  for (let index = 0; index < matches.length; index++) {
    const match = matches[index];
    records.push({
      path: match[2],
      body: source.slice(
        match.index,
        matches[index + 1]?.index ?? source.length,
      ),
    });
  }
  return records;
}

function verifyRoute(route, routes, appGuarded) {
  const path = route.path.replace(/^\//, "");
  const nestedInApp = path.startsWith("app/");
  const routePath = nestedInApp ? path.slice("app/".length) : path;
  const record = routes.find((candidate) => candidate.path === routePath);
  if (!record)
    fail(
      `La ruta declarada en el catálogo no existe en Angular: ${route.path}.`,
    );
  const body = record.body;
  if (route.guard === "public") {
    if (
      /\b(?:authGuard|requireSuperadmin|requireAdminOrSuperadmin)\b/.test(body)
    )
      fail(
        `La ruta ${route.path} se declara pública, pero tiene una guarda Angular.`,
      );
  } else if (route.guard === "authenticated") {
    if (!/\bauthGuard\b/.test(body) && !(nestedInApp && appGuarded))
      fail(`No se encuentra una guarda de autenticación para ${route.path}.`);
  } else if (route.guard === "admin-or-superadmin") {
    if (!/\brequireAdminOrSuperadmin\b/.test(body))
      fail(
        `La ruta ${route.path} no usa requireAdminOrSuperadmin como declara el catálogo.`,
      );
  } else if (route.guard === "superadmin") {
    if (!/\brequireSuperadmin\b/.test(body))
      fail(
        `La ruta ${route.path} no usa requireSuperadmin como declara el catálogo.`,
      );
  } else fail(`Guarda no admitida en ${route.path}: ${route.guard}.`);
}

async function verifyCatalog() {
  const catalog = await readJson(CATALOG_PATH);
  if (catalog.schemaVersion !== 1)
    fail(`schemaVersion no soportada: ${catalog.schemaVersion}.`);
  const { controllers, endpoints, sourceByPath } =
    await extractSpringMappings();
  const errors = [];
  const capabilityIds = catalog.capabilities.map((capability) => capability.id);
  if (!unique(capabilityIds)) errors.push("Hay IDs de capacidad duplicados.");

  const capabilityByController = new Map();
  const capabilities = new Map(
    catalog.capabilities.map((capability) => [capability.id, capability]),
  );
  for (const capability of catalog.capabilities) {
    if (!SUPPORTED_COVERAGE.has(capability.portalCoverage)) {
      errors.push(
        `${capability.id}: portalCoverage no admitido (${capability.portalCoverage}).`,
      );
    }
    if (
      !Array.isArray(capability.controllers) ||
      !capability.controllers.length
    )
      errors.push(`${capability.id}: falta controllers.`);
    for (const controller of capability.controllers ?? []) {
      if (capabilityByController.has(controller))
        errors.push(`${controller}: asignado a más de una capacidad.`);
      capabilityByController.set(controller, capability.id);
    }
    if (!Array.isArray(capability.tests) || !capability.tests.length)
      errors.push(`${capability.id}: añade al menos una referencia de prueba.`);
    if (!Array.isArray(capability.documents) || !capability.documents.length)
      errors.push(
        `${capability.id}: añade al menos una referencia documental.`,
      );
    if (
      capability.portalCoverage === "api-only" &&
      (!capability.apiOnlyReason || capability.uiRoutes?.length)
    )
      errors.push(
        `${capability.id}: una capacidad api-only requiere motivo y no puede declarar rutas del portal.`,
      );
    if (capability.portalCoverage === "partial" && !capability.gap)
      errors.push(
        `${capability.id}: una cobertura parcial requiere describir el hueco.`,
      );
    if (
      capability.portalCoverage === "hosted-and-api" &&
      (!capability.apiOnlyReason || !capability.apiOnlyEndpoints?.length)
    )
      errors.push(
        `${capability.id}: una cobertura hosted-and-api requiere endpoints API-only y su motivo.`,
      );
    if (
      capability.portalCoverage === "hosted-flow" &&
      !capability.screenFiles?.length
    )
      errors.push(
        `${capability.id}: hosted-flow requiere referencias a las pantallas alojadas.`,
      );
    if (
      ["portal", "infrastructure"].includes(capability.portalCoverage) &&
      !capability.uiRoutes?.length
    )
      errors.push(
        `${capability.id}: la capacidad de portal requiere rutas UI.`,
      );
    for (const role of capability.roles ?? []) {
      const present = (capability.controllers ?? []).some((name) => {
        const controller = controllers.find((entry) => entry.name === name);
        return (
          controller &&
          sourceByPath.get(resolve(ROOT, controller.source))?.includes(role)
        );
      });
      if (!present)
        errors.push(
          `${capability.id}: no se localiza ${role} en los controladores declarados.`,
        );
    }
    for (const route of capability.uiRoutes ?? []) {
      if (!route.path || !route.guard)
        errors.push(`${capability.id}: cada uiRoute requiere path y guard.`);
    }
  }

  const discoveredControllerNames = new Set(
    controllers.map((controller) => controller.name),
  );
  for (const controller of controllers) {
    if (!capabilityByController.has(controller.name))
      errors.push(
        `Controller sin capacidad: ${controller.name} (${controller.source}).`,
      );
    else if (!capabilities.has(capabilityByController.get(controller.name)))
      errors.push(`${controller.name}: referencia una capacidad desconocida.`);
  }
  for (const name of capabilityByController.keys()) {
    if (!discoveredControllerNames.has(name))
      errors.push(`Controller obsoleto en catálogo: ${name}.`);
  }

  const routeSourcePath = resolve(ROOT, catalog.routeSource);
  const routeSource = await readFile(routeSourcePath, "utf8");
  const routes = routeRecords(routeSource);
  const appRoute = routes.find((route) => route.path === "app");
  const appGuarded = Boolean(
    appRoute &&
    /\b(?:canActivate|canMatch)\s*:\s*\[[^\]]*\bauthGuard\b/.test(
      appRoute.body,
    ),
  );
  if (!appGuarded)
    errors.push(
      `${catalog.routeSource}: la ruta padre /app debe conservar authGuard.`,
    );
  for (const capability of catalog.capabilities) {
    for (const route of capability.uiRoutes ?? []) {
      try {
        verifyRoute(route, routes, appGuarded);
      } catch (error) {
        errors.push(`${capability.id}: ${error.message}`);
      }
    }
  }

  const seenReferences = new Set();
  for (const capability of catalog.capabilities) {
    for (const reference of [
      ...(capability.tests ?? []),
      ...(capability.documents ?? []),
      ...(capability.screenFiles ?? []),
    ]) {
      const absolute = resolve(ROOT, reference);
      if (seenReferences.has(`${capability.id}:${reference}`))
        errors.push(`${capability.id}: referencia repetida ${reference}.`);
      seenReferences.add(`${capability.id}:${reference}`);
      try {
        await readFile(absolute);
      } catch {
        errors.push(`${capability.id}: no existe la referencia ${reference}.`);
      }
    }
  }

  for (const contract of catalog.roleContracts ?? []) {
    const serverText = await readFile(
      resolve(ROOT, contract.serverEvidence),
      "utf8",
    ).catch(() => "");
    if (!serverText.includes(contract.id))
      errors.push(
        `No se encuentra el rol ${contract.id} en ${contract.serverEvidence}.`,
      );
    const routeGuard = routeSource.includes(`${contract.portalGuard}`);
    if (!routeGuard)
      errors.push(
        `La guarda ${contract.portalGuard} del rol ${contract.id} ya no aparece en ${catalog.routeSource}.`,
      );
  }

  const portalTypes = await readFile(
    resolve(ROOT, catalog.apiClientSource),
    "utf8",
  );
  for (const type of catalog.dtoContracts ?? []) {
    const javaPath = resolve(
      ROOT,
      `apps/auth-server/src/main/java/es/construk/authserver/data/response/${type}.java`,
    );
    let javaText = "";
    try {
      javaText = await readFile(javaPath, "utf8");
    } catch {
      errors.push(`Falta el DTO Java ${type}.`);
    }
    if (
      !new RegExp(`(?:record|class|interface|enum)\\s+${type}\\b`).test(
        javaText,
      )
    )
      errors.push(`No se declara el DTO Java ${type}.`);
    if (!new RegExp(`export\\s+type\\s+${type}\\b`).test(portalTypes))
      errors.push(`El cliente Angular no declara el DTO ${type}.`);
  }

  const expected = new Map();
  for (const endpoint of endpoints) {
    const capability = capabilityByController.get(endpoint.controller);
    const key = endpointKey(endpoint);
    if (expected.has(key))
      errors.push(
        `Mapping Spring duplicado: ${endpoint.method} ${endpoint.path} (${endpoint.controller}).`,
      );
    expected.set(key, { endpoint, capability });
  }
  const recorded = new Map();
  for (const endpoint of catalog.endpoints ?? []) {
    const key = endpointKey(endpoint);
    if (recorded.has(key))
      errors.push(
        `Mapping repetido en el catálogo: ${endpoint.method} ${endpoint.path} (${endpoint.controller}).`,
      );
    recorded.set(key, endpoint);
    const actual = expected.get(key);
    if (!actual)
      errors.push(
        `Mapping obsoleto o distinto en catálogo: ${endpoint.method} ${endpoint.path} (${endpoint.controller}).`,
      );
    else if (endpoint.capability !== actual.capability)
      errors.push(
        `${endpoint.method} ${endpoint.path}: capacidad ${endpoint.capability} no coincide con ${actual.capability}.`,
      );
  }
  for (const [key, { endpoint }] of expected) {
    if (!recorded.has(key))
      errors.push(
        `Mapping sin inventariar: ${endpoint.method} ${endpoint.path} (${endpoint.controller}).`,
      );
  }

  const portalApiCalls = await extractPortalApiCalls(catalog.apiClientSource);
  const adminMappings = endpoints.filter((endpoint) =>
    endpoint.path.startsWith("/admin/"),
  );
  const unlinkedKey = (endpoint) =>
    `${endpoint.method} ${endpoint.path} ${endpoint.controller}`;
  const unlinked = new Map();
  for (const entry of catalog.unlinkedEndpoints ?? []) {
    const key = unlinkedKey(entry);
    if (unlinked.has(key))
      errors.push(
        `Excepción repetida para endpoint sin llamada de portal: ${key}.`,
      );
    unlinked.set(key, entry);
    if (!["alias", "gap"].includes(entry.status))
      errors.push(`${key}: status debe ser alias o gap.`);
    if (!entry.reason)
      errors.push(
        `${key}: documenta el motivo de no tener llamada directa desde el portal.`,
      );
    const actual = endpoints.find(
      (endpoint) =>
        endpoint.method === entry.method &&
        endpoint.path === entry.path &&
        endpoint.controller === entry.controller,
    );
    if (!actual)
      errors.push(
        `${key}: la excepción ya no corresponde a un mapping Spring.`,
      );
    else if (capabilityByController.get(entry.controller) !== entry.capability)
      errors.push(
        `${key}: la capacidad declarada no coincide con la asignación del controlador.`,
      );
    if (
      portalApiCalls.some(
        (call) =>
          call.method === entry.method &&
          call.path === entry.path.replace(/\{[^}]+\}/g, "{}"),
      )
    )
      errors.push(
        `${key}: sigue cubierta por una llamada del portal; elimina la excepción obsoleta.`,
      );
    if (entry.status === "alias") {
      if (!entry.canonicalEndpoint)
        errors.push(`${key}: alias requiere canonicalEndpoint.`);
      const canonicalPath = entry.canonicalEndpoint;
      const canonicalExists = endpoints.some(
        (endpoint) =>
          endpoint.method === entry.method &&
          endpoint.path === canonicalPath &&
          endpoint.controller === entry.controller,
      );
      if (!canonicalExists)
        errors.push(
          `${key}: canonicalEndpoint ${canonicalPath} no pertenece al mismo mapping/controller.`,
        );
      const canonicalIsCalled = portalApiCalls.some(
        (call) =>
          call.method === entry.method &&
          call.path === canonicalPath.replace(/\{[^}]+\}/g, "{}"),
      );
      const canonicalHasGap = (catalog.unlinkedEndpoints ?? []).some(
        (candidate) =>
          candidate.status === "gap" &&
          candidate.method === entry.method &&
          candidate.path === canonicalPath &&
          candidate.controller === entry.controller,
      );
      if (!canonicalIsCalled && !canonicalHasGap)
        errors.push(
          `${key}: el endpoint canónico no tiene llamada de portal ni un hueco documentado.`,
        );
    }
  }
  for (const endpoint of adminMappings) {
    const path = endpoint.path.replace(/\{[^}]+\}/g, "{}");
    const calledByPortal = portalApiCalls.some(
      (call) => call.method === endpoint.method && call.path === path,
    );
    if (!calledByPortal && !unlinked.has(unlinkedKey(endpoint)))
      errors.push(
        `Endpoint administrativo sin llamada de portal ni clasificación de alias/hueco: ${endpoint.method} ${endpoint.path} (${endpoint.controller}).`,
      );
  }

  const apiOnly = [];
  for (const capability of catalog.capabilities) {
    const owned = endpoints.filter((endpoint) =>
      capability.controllers.includes(endpoint.controller),
    );
    if (capability.portalCoverage === "api-only") {
      apiOnly.push(
        ...owned.map((endpoint) => ({
          ...endpoint,
          capability: capability.id,
          reason: capability.apiOnlyReason,
        })),
      );
    }
    for (const candidate of capability.apiOnlyEndpoints ?? []) {
      const matches = owned.filter(
        (endpoint) =>
          endpoint.method === candidate.method &&
          endpoint.path === candidate.path,
      );
      if (!matches.length)
        errors.push(
          `${capability.id}: apiOnlyEndpoint no existe (${candidate.method} ${candidate.path}).`,
        );
      else
        apiOnly.push(
          ...matches.map((endpoint) => ({
            ...endpoint,
            capability: capability.id,
            reason: capability.gap ?? capability.apiOnlyReason,
          })),
        );
    }
  }

  if (errors.length) {
    console.error(`Catálogo inválido (${errors.length} problemas):`);
    for (const error of errors) console.error(`- ${error}`);
    process.exitCode = 1;
    return;
  }

  const counts = new Map();
  for (const capability of catalog.capabilities) {
    counts.set(
      capability.portalCoverage,
      (counts.get(capability.portalCoverage) ?? 0) + 1,
    );
  }
  console.log(
    `Catálogo válido: ${controllers.length}/${controllers.length} controladores y ${endpoints.length}/${endpoints.length} mappings Spring; ${catalog.capabilities.length} capacidades.`,
  );
  console.log(
    `Cobertura: ${[...counts].map(([coverage, count]) => `${coverage}=${count}`).join(", ")}.`,
  );
  const unlinkedSummary = [...unlinked.values()].filter(
    (entry) => entry.status === "gap",
  );
  console.log(
    `API del portal: ${portalApiCalls.length} llamadas; ${adminMappings.length} mappings administrativos; ${unlinked.size - unlinkedSummary.length} aliases y ${unlinkedSummary.length} huecos sin llamada directa.`,
  );
  console.log(
    `Mappings sin pantalla directa en Portal Admin: ${apiOnly.length}.`,
  );
  for (const endpoint of apiOnly) {
    const constraints = endpoint.params?.length
      ? ` params=${JSON.stringify(endpoint.params)}`
      : "";
    console.log(
      `- ${endpoint.method} ${endpoint.path}${constraints} [${endpoint.controller}; ${endpoint.capability}]`,
    );
  }
  for (const entry of unlinkedSummary)
    console.log(
      `Hueco UI: ${entry.method} ${entry.path} [${entry.controller}; ${entry.capability}] — ${entry.reason}`,
    );
}

const [, , command] = process.argv;
const catalog = await readJson(CATALOG_PATH);
const { controllers, endpoints } = await extractSpringMappings();
if (command === "--refresh")
  await refreshCatalog(catalog, controllers, endpoints);
else if (command === undefined) await verifyCatalog();
else
  fail(
    `Argumento no admitido: ${command}. Usa --refresh para regenerar la sección endpoints.`,
  );

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url) &&
  process.exitCode
)
  process.exit(process.exitCode);
