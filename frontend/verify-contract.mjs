import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import {parse} from 'yaml';

const schemaURL = 'https://spec.openapis.org/oas/3.1/schema/2025-11-23';
const expectedDigest = '1b8ccc6e34234b17536f2dd0eb3597142a32bd108438cd42471a5fca4c1a07ef';
const source = process.env.SIGILO_OAS_SCHEMA_FILE;
const schemaBytes = source ? await readFile(source) : await downloadSchema();
assert.equal(createHash('sha256').update(schemaBytes).digest('hex'), expectedDigest, 'OpenAPI meta-schema digest mismatch');

const api = parse(await readFile(new URL('../api/openapi.yaml', import.meta.url), 'utf8'), {uniqueKeys: true});
assert.equal(api.openapi, '3.1.1');
const ajv = new Ajv2020({strict: false, inlineRefs: false});
addFormats(ajv);
ajv.addFormat('media-range', /^[A-Za-z0-9!#$&^_.+*-]+\/[A-Za-z0-9!#$&^_.+*-]+$/);

// Ajv does not resolve the isolated structural schema's dynamic anchor as intended.
const metadata = JSON.parse(schemaBytes, (name, value) => {
  if (name === '$dynamicAnchor') {
    assert.equal(value, 'meta');
    return undefined;
  }
  if (value !== null && typeof value === 'object' && Object.hasOwn(value, '$dynamicRef')) {
    assert.deepEqual(value, {$dynamicRef: '#meta'});
    return {$ref: '#/$defs/schema'};
  }
  return value;
});
const validate = ajv.compile(metadata);
assert.ok(validate(api), ajv.errorsText(validate.errors));

let references = 0;
const resolve = (ref) => {
  assert.ok(ref.startsWith('#/'), 'only local references are allowed');
  return ref.slice(2).split('/').reduce((value, part) => {
    const key = part.replaceAll('~1', '/').replaceAll('~0', '~');
    assert.ok(Object.hasOwn(value, key), ref);
    return value[key];
  }, api);
};

const inspect = (item) => {
  if (item === null || typeof item !== 'object') return;
  if (item.$ref) {
    resolve(item.$ref);
    references++;
  }
  for (const value of Object.values(item)) inspect(value);
};
inspect(api);

const localize = (value) => {
  if (Array.isArray(value)) return value.map(localize);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([name, item]) => [
    name, name === '$ref' ? item.replace('#/components/schemas/', '#/$defs/') : localize(item),
  ]));
};
const definitions = localize(api.components.schemas);
let examples = 0;
const verifyContent = (entry) => {
  if (entry?.$ref) entry = resolve(entry.$ref);
  for (const media of Object.values(entry?.content ?? {})) {
    const accepts = ajv.compile({...localize(media.schema), $defs: definitions});
    if (Object.hasOwn(media, 'example')) {
      assert.ok(accepts(media.example), ajv.errorsText(accepts.errors));
      examples++;
    }
  }
};

assert.deepEqual(api.paths['/api/v1/me'].get.security, [{bffSession: []}, {idpAccessToken: []}]);
assert.equal(api.components.securitySchemes.idpAccessToken.scheme, 'bearer');
const consume = api.paths['/api/v1/secrets/consume'].post;
assert.deepEqual(consume.security, [{}, {bffSession: [], csrf: []}, {idpAccessToken: []}]);
assert.deepEqual(consume['x-sigilo-scopes'], ['secrets:consume']);

const operations = new Set();
const envelopeOperations = [];
for (const [pathname, path] of Object.entries(api.paths)) {
  for (const [method, operation] of Object.entries(path)) {
    if (!['get', 'put', 'post', 'delete', 'patch', 'options', 'head', 'trace'].includes(method)) continue;
    assert.ok(operation.operationId && !operations.has(operation.operationId), operation.operationId);
    operations.add(operation.operationId);
    for (const requirement of operation.security ?? []) {
      for (const scheme of Object.keys(requirement)) assert.ok(api.components.securitySchemes[scheme], scheme);
    }
    verifyContent(operation.requestBody);
    for (const declaration of Object.values(operation.responses)) {
      const response = declaration.$ref ? resolve(declaration.$ref) : declaration;
      verifyContent(response);
      if (response.content?.['application/json']?.schema?.$ref === '#/components/schemas/Envelope') {
        envelopeOperations.push(method + ' ' + pathname);
      }
    }
  }
}
assert.deepEqual(envelopeOperations, ['post /api/v1/secrets/consume']);
console.log('OpenAPI validado: %d operações, %d referências, %d exemplos', operations.size, references, examples);

async function downloadSchema() {
  const response = await fetch(schemaURL, {redirect: 'error', signal: AbortSignal.timeout(15000)});
  assert.ok(response.ok, 'OpenAPI meta-schema unavailable');
  return Buffer.from(await response.arrayBuffer());
}
