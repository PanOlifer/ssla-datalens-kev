const fs=require('fs'),vm=require('vm'),assert=require('assert/strict');
const html=fs.readFileSync(require('path').join(__dirname,'..','Решение','Локальная_контрольная_визуализация.html'),'utf8');
class El{constructor(){this.value='';this.textContent='';this.style={};this.children=[];this.handlers={}}append(...els){this.children.push(...els)}replaceChildren(){this.children=[];this.textContent=''}addEventListener(e,handler){this.handlers[e]=handler}}
const ids=new Map();const get=id=>{if(!ids.has(id))ids.set(id,new El());return ids.get(id)};get('limit').value='14';
const context={document:{getElementById:get,createElement:()=>new El(),createTextNode:t=>t}};
vm.createContext(context);vm.runInContext(html.match(/<script>([\s\S]*)<\/script>/)[1],context);
const n=id=>Number(get(id).textContent.replace(/\s/g,''));
assert.equal(n('k_total'),1861);assert.equal(n('k_known'),366);assert.equal(n('k_due'),572);
get('year').value='2026';get('year').handlers.change();assert.equal(n('k_total'),377);assert.equal(n('k_known'),30);assert.equal(n('k_due'),333);
get('limit').value='21';get('limit').handlers.change();assert.equal(n('k_due'),377);
get('vendor').value='Microsoft';get('vendor').handlers.change();assert.equal(n('k_total'),46);
assert.equal(n('k_known'),5);assert.equal(n('k_due'),46);
get('limit').value='14';get('limit').handlers.change();assert.equal(n('k_due'),35);assert.equal(n('k_total'),46);
get('vendor').value='Cisco';get('vendor').handlers.change();assert.equal(n('k_total'),24);assert.equal(n('k_due'),23);assert.equal(n('k_known'),2);
get('limit').value='21';get('limit').handlers.change();assert.equal(n('k_due'),24);
get('reset').handlers.click();assert.equal(n('k_total'),1861);assert.equal(n('k_due'),572);
get('limit').value='21';get('limit').handlers.change();assert.equal(n('k_due'),1597);
console.log('PASS: JS data calculations and filter handlers (mock DOM; not browser visual test)');
