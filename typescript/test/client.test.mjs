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
