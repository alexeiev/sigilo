import {readFile, writeFile} from 'node:fs/promises';
import https from 'node:https';

const serviceAccount = '/var/run/secrets/kubernetes.io/serviceaccount';
const work = '/run/lease-work';
const {LEASE_CONFIGMAP, POSTGRES_CLAIM, KUBERNETES_SERVICE_HOST, KUBERNETES_SERVICE_PORT_HTTPS} = process.env;
const namespace = (await readFile(serviceAccount + '/namespace', 'utf8')).trim();
const resource = '/api/v1/namespaces/' + namespace;
const configPath = resource + '/configmaps/' + LEASE_CONFIGMAP;
const claimPath = resource + '/persistentvolumeclaims/' + POSTGRES_CLAIM;
const ca = await readFile(serviceAccount + '/ca.crt');

async function api(path, body) {
  const token = (await readFile(serviceAccount + '/token', 'utf8')).trim();
  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: KUBERNETES_SERVICE_HOST,
      port: KUBERNETES_SERVICE_PORT_HTTPS ?? 443,
      servername: 'kubernetes.default.svc',
      method: body ? 'PUT' : 'GET',
      ca, path, headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
    }, res => {
      res.setEncoding('utf8');
      let raw = '';
      res.on('data', chunk => raw += chunk);
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          try { resolve(JSON.parse(raw)); } catch (error) { reject(error); }
        } else {
          reject(new Error('Kubernetes API returned HTTP ' + res.statusCode));
        }
      });
      res.on('error', reject);
    });
    req.setTimeout(5000, () => req.destroy(new Error('Kubernetes API timed out')));
    req.on('error', reject);
    req.end(body ? JSON.stringify(body) : undefined);
  });
}

function storage(claim) {
  if (claim.status.phase !== 'Bound' || claim.metadata.deletionTimestamp || !claim.spec.volumeName) {
    throw new Error('PostgreSQL PVC is not bound');
  }
  return claim.metadata.uid + '/' + claim.spec.volumeName;
}

async function snapshot() {
  const config = await api(configPath);
  const state = config.data ?? {};
  if (state.hold === 'true') throw new Error('manual restore hold');
  const claim = await api(claimPath);
  await Promise.all([
    writeFile(work + '/snapshot', JSON.stringify({config, binding: storage(claim)})),
    writeFile(work + '/witness', state.checkpoint ?? '{}'),
    writeFile(work + '/approved', state['approved-started'] ?? ''),
  ]);
}

function decode(value) {
  return JSON.parse(Buffer.from(value, 'base64').toString('utf8'));
}

async function publish() {
  const {config, binding} = JSON.parse(await readFile(work + '/snapshot', 'utf8'));
  const [decision, exact, proof, grant] = (await readFile(work + '/observation', 'utf8')).trim().split('|');
  const state = config.data ?? {};
  const checkpoint = decode(proof);
  const lease = decode(grant);
  const existing = state.checkpoint && JSON.parse(state.checkpoint);
  const current = state['lease.json'] && JSON.parse(state['lease.json']);
  const coherent = existing && state.binding === binding && Boolean(current?.primary_started_at);
  const manual = Boolean(state['approved-started']) && exact === 'true';
  const firstBoot = !state.checkpoint && !state.binding && !state['approved-started'] &&
    config.metadata.annotations?.['sigilo.io/first-boot'] === 'true' && exact === 'true' &&
    Date.parse(config.metadata.creationTimestamp) <= Date.parse(checkpoint.started);
  const continued = coherent && (decision === 'same-primary' || decision === 'continuous-restart');
  if ((!continued && !manual && !firstBoot) || (state['approved-started'] && !manual)) {
    throw new Error('restore or unproved continuity requires fresh approval');
  }
  if (storage(await api(claimPath)) !== binding) throw new Error('PostgreSQL PVC changed during the probe');

  const next = {...state, checkpoint: JSON.stringify(checkpoint), binding};
  if (manual) delete next['approved-started'];
  const annotations = {...config.metadata.annotations};
  delete annotations['sigilo.io/first-boot'];
  // Renew with seven minutes remaining. A failed update is retried in the next cycle.
  if (!current || current.primary_started_at !== lease.primary_started_at ||
      current.generation !== lease.generation || Date.parse(current.not_after) <= Date.now() + 420000 ||
      manual) {
    next['lease.json'] = JSON.stringify(lease);
  }
  // An operator changing hold or approval during the probe wins this race.
  await api(configPath, {...config, metadata: {...config.metadata, annotations}, data: next});
  if (manual) console.log('Accepted explicit primary approval');
  else if (decision === 'continuous-restart') console.log('Accepted PostgreSQL restart on the witnessed volume');
  else if (firstBoot) console.log('Initialized the PostgreSQL continuity checkpoint');
}

try {
  if (process.argv[2] === 'snapshot') await snapshot();
  else if (process.argv[2] === 'publish') await publish();
  else throw new Error('invalid lease publisher action');
} catch (error) {
  console.error('Lease blocked: ' + error.message);
  process.exitCode = 1;
}
