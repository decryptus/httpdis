import assert from 'node:assert/strict';
import test from 'node:test';
import {createClient} from '@decryptus/httpdis';

const origin = 'https://portal.example.org';
const routes = {list:'/api/v1/list'};
const identity = x => x;
const response = (status=200, json=async()=>({ok:true})) => ({status,json});

test('only fixed origin-relative routes, validated credentials and no redirects', async()=>{
  for (const url of ['http://example.org',origin+'/other','https://user@example.org']) {
    assert.throws(()=>createClient(url,routes,fetch));
  }
  for (const list of ['//evil.example.org','/a/../b','/a?redirect','/x%2fy','/a\\b']) {
    assert.throws(()=>createClient(origin,{list},fetch));
  }
  const c = createClient(origin,routes,fetch);
  assert.throws(()=>c.setSession({kind:'bearer',token:'a\nb'}));
  await assert.rejects(c.post('toString',{},identity),/invalid_route/);
});

test('cookie, token and signed-out headers stay separate', async()=>{
  const calls=[];
  const c=createClient(origin,routes,async(url,options)=>{
    assert.equal(url,origin+routes.list);
    assert.equal(options.redirect,'error');
    calls.push(options);
    return response(calls.length===2 ? 401 : 200);
  });
  c.setSession({kind:'cookie',csrf:'marker'});
  await c.post('list',{},identity);
  c.setSession({kind:'bearer',token:'opaque'});
  await assert.rejects(c.post('list',{},identity),{code:'unauthorized'});
  await c.post('list',{},identity);
  assert.equal(calls[0].headers['X-CSRF-Token'],'marker');
  assert.equal(calls[1].headers.Authorization,'Bearer opaque');
  assert.equal(calls[1].headers['X-CSRF-Token'],undefined);
  assert.equal(calls[2].headers.Authorization,undefined);
  assert.deepEqual(calls.map(c=>c.credentials),['same-origin','omit','omit']);
});

test('a stale response cannot clear the next session or return its data', async()=>{
  for (const status of [401,200]) {
    let finish;
    const c=createClient(origin,routes,()=>new Promise(resolve=>{finish=resolve}));
    const p=c.post('list',{},identity);
    c.clear();
    finish(response(status));
    await assert.rejects(p,{code:'stale_session'});
  }
});

test('cancellation during JSON decoding discards late data',async()=>{
  const c=createClient(origin,routes,async()=>response(200,async()=>{c.clear();return {}}));
  await assert.rejects(c.post('list',{},identity),{code:'stale_session'});
});

test('one attempt only, stable errors and no provider text', async()=>{
  for (const [status,code] of [[0,'transport_unknown'],[409,'conflict'],[403,'forbidden'],
    [429,'limited'],[500,'http_error'],[200,'invalid_response']]) {
    let count=0;
    const c=createClient(origin,routes,async()=>{
      count++;
      if (!status) throw Error('private');
      return response(status);
    });
    await assert.rejects(c.post('list',{},()=>{throw Error('private')}),{code,message:code});
    assert.equal(count,1);
  }
});

test('transport abort on deadline, even for writes',async()=>{
  const c=createClient(origin,routes,(_,init)=>new Promise((_,reject)=>{
    init.signal.addEventListener('abort',()=>reject(Error('aborted')));
  }),5);
  await assert.rejects(c.post('list',{},identity),{code:'transport_unknown'});
});

test('GET uses fixed routes and omits body and write-only headers', async () => {
  const calls = [];
  const c = createClient(origin, routes, async (url, init) => {
    calls.push({url, init});
    return response(204, assert.fail);
  });
  c.setSession({kind:'cookie', csrf:'marker'});
  assert.equal(await c.get('list', identity), undefined);
  assert.equal(calls[0].url, origin + routes.list);
  const {method, body, credentials, headers} = calls[0].init;
  assert.deepEqual([method, body, credentials, headers],
    ['GET', undefined, 'same-origin', {Accept:'application/json'}]);
  await assert.rejects(c.get('other', identity), /invalid_route/);
});

test('cancelling one request leaves its session and later requests intact', async () => {
  const calls = [];
  let finish;
  const c = createClient(origin, routes, async (_, init) => {
    calls.push(init);
    if (calls.length === 1) return new Promise(resolve => {finish = resolve});
    return response();
  });
  c.setSession({kind:'bearer', token:'opaque'});
  const controller = new AbortController();
  const first = c.post('list', {}, assert.fail, controller.signal);
  controller.abort();
  await assert.rejects(first, {code:'cancelled'});
  assert.ok(calls[0].signal.aborted);
  await assert.rejects(c.get('list', identity, controller.signal), {code:'cancelled'});
  finish(response(401));
  await c.get('list', identity);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers.Authorization, 'Bearer opaque');
});

test('deadlines cover unresponsive transport, JSON and application decoding', async () => {
  const never = () => new Promise(() => {});
  for (const [transport, decode] of [[never, identity],
    [async () => response(200, never), identity], [async () => response(), never]]) {
    const c = createClient(origin, routes, transport, 5);
    await assert.rejects(c.get('list', decode), {code:'transport_unknown'});
  }
});

test('a 401 invalidates other pending calls, even with a stalled adapter', async () => {
  let first = true;
  const c = createClient(origin, routes, async () => {
    if (!first) return response(401);
    first = false;
    return new Promise(() => {});
  });
  const waiting = c.get('list', identity);
  await assert.rejects(c.post('list', {}, identity), {code:'unauthorized'});
  await assert.rejects(waiting, {code:'stale_session'});
});

test('invalid status and session changes during serialization fail closed', async () => {
  let count = 0;
  const c = createClient(origin, routes, async () => { count++; return response(NaN); });
  await assert.rejects(c.get('list', identity), {code:'transport_unknown'});
  await assert.rejects(c.post('list', {toJSON(){c.clear(); return {}}}, identity),
    {code:'stale_session'});
  assert.equal(count, 1);
});

test('synchronous transport cancellation and failure report one stable error', async () => {
  const controller = new AbortController();
  const c = createClient(origin, routes, () => {
    controller.abort();
    throw new Error('private');
  });
  await assert.rejects(c.get('list', identity, controller.signal), {code:'cancelled'});
});
