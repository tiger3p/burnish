import test from 'node:test';
import assert from 'node:assert/strict';
import {nativeQuery,routing,counts} from './native-join.mjs';
const stage=(kind,input)=>({field:'parent',direction:'incoming',target_kind:kind,...(input===undefined?{}:{input})});
test('native nested join keeps target predicate within the same child',()=>{
  const q=nativeQuery({kinds:['D0'],query:{match_all:{}},limit:10,relations:{stages:[stage('D1'),{...stage('D2',0),query:{nodes:[{term:{field:'body',value:'x'}}],root:0}}],conditions:[{exists:{stage:1}},{exists:{stage:0,where:0}}],root:1}});
  const outer=q.query.constant_score.filter.bool.filter.at(-1).has_child;
  assert.equal(outer.type,'D1');
  const inner=outer.query.bool.filter.at(-1).has_child;
  assert.equal(inner.type,'D2'); assert.deepEqual(inner.query.bool.filter[0],{term:{body:'x'}});
});
test('NOT excludes root parents rather than matching a different child',()=>{
  const q=nativeQuery({kinds:['D0'],limit:10,relations:{stages:[stage('D1')],conditions:[{exists:{stage:0}},{not:0}],root:1}});
  assert.equal(q.query.constant_score.filter.bool.filter.at(-1).bool.must_not[0].has_child.type,'D1');
});
test('grandchild routing follows every ancestor, not its immediate parent id',()=>{
  let n=24999; for(let i=9;i>=0;i--) n%=counts[i];
  assert.equal(routing(10,24999),routing(0,n));
  assert.equal(counts.reduce((a,b)=>a+b),100000);
});
