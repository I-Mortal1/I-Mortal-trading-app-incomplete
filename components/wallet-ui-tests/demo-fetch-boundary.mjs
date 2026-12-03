// Synthetic fetch only: no real accounts, network calls or signing.
import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const source=process.argv[2]?pathToFileURL(resolve(process.argv[2])):new URL('../../tools/demo-export/public/demo-bootstrap.js',import.meta.url);
const dom=new JSDOM('',{url:'https://demo.invalid/wallet.html',runScripts:'outside-only'}),w=dom.window,reads=[];
w.Response=Response;
w.fetch=async(input,options)=>{reads.push({input,options});return new Response(JSON.stringify(String(input).includes('demo-')?[]:{asset:true}),{headers:{'Content-Type':'application/json'}});};
try{
 w.eval(await readFile(source,'utf8'));await w.__demoReady;
 let cases=0;
 for(const method of ['POST','PUT','PATCH','DELETE','HEAD']){
  const count=reads.length;
  assert.equal((await w.fetch(new Request('https://demo.invalid/public.json',{method}))).status,409,method+' carried by Request must be blocked');
  assert.equal(reads.length,count,'blocked Request must not reach native fetch');cases++;
 }
 for(const options of [{method:'POST'},{method:'post'},{method:'DELETE'},{method:null}]){
  const count=reads.length;
  assert.equal((await w.fetch(new Request('https://demo.invalid/public.json'),options)).status,409);
  assert.equal(reads.length,count);cases++;
 }
 for(const input of [new Request('https://external.invalid/public.json'),new URL('https://external.invalid/public.json'),new Request('https://demo.invalid/auth/register')]){
  const count=reads.length;assert.equal((await w.fetch(input)).status,409);assert.equal(reads.length,count);cases++;
 }
 for(const input of ['/public.json',new URL('https://demo.invalid/public.json'),new Request('https://demo.invalid/public.json')]){
  assert.deepEqual(await (await w.fetch(input)).json(),{asset:true});cases++;
 }
 assert.deepEqual(await (await w.fetch('/public.json',{method:'get'})).json(),{asset:true});cases++;
 assert.deepEqual(await (await w.fetch(new Request('https://demo.invalid/public.json',{method:'POST'}),{method:'GET'})).json(),{asset:true});cases++;
 let methodReads=0;
 const changingOptions={get method(){return ++methodReads===1?'GET':'POST';}};
 assert.deepEqual(await (await w.fetch('/public.json',changingOptions)).json(),{asset:true});
 assert.equal(reads.at(-1).options.method,'GET','forward only the method that passed validation');cases++;
 assert.deepEqual(await (await w.fetch(new URL('https://demo.invalid/market/networks'))).json(),[]);cases++;
 console.log(`Passed ${cases} demo effective-method and URL/Request boundary cases. Synthetic fetch only.`);
}finally{w.close();}
