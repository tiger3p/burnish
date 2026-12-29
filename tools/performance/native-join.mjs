// A single-parent forest representable by both native join engines.
import { mkdir, open, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { rows } from './oracle.mjs';
import { entity, keyBytes } from './workload.mjs';
import { generateText } from './relation-text.mjs';
export const counts = [1000,2000,3000,4000,5000,6000,8000,11000,15000,20000,25000];
export function routing(level, n) {
  for (let i = level - 1; i >= 0; i--) n %= counts[i];
  return `D0:${Buffer.from(keyBytes(n)).toString('hex')}`;
}
export async function generate(directory, samples = 20) {
  directory = resolve(directory); await mkdir(directory, { recursive: false });
  const seedPath = resolve(directory, 'base.jsonl'), out = await open(seedPath, 'wx');
  let g = 0;
  try {
    for (let level = 0; level < counts.length; level++) for (let n = 0; n < counts[level]; n++, g++) {
      const row = entity(g, [100000,0,0]), m = row.mutation;
      m.key = {kind: `D${level}`, key: keyBytes(n)};
      m.body.fields.category = (Math.imul(n + level * 100003, 2654435761) >>> 16) % 32;
      m.body.references = level ? {parent: [{kind: `D${level-1}`, key: {$bytes: keyBytes(n % counts[level-1])}}]} : {};
      await out.write(JSON.stringify(row)+'\n');
    }
  } finally { await out.close(); }
  const fields = ['title','body'].map(name=>({name,type:'text',analyzer:'whitespace'})).concat(['price','stock','status','category','updated_at'].map(name=>({name,type:'i64'})));
  const base = {schema:1,profile:'native-join',entities:g,counts,edges:99000,seed_count:g,seed_input:seedPath,seed_mode:'set',page_probe_enabled:false,
    definitions:counts.map((_,i)=>({kind:`D${i}`,fields,references:i?[{name:'parent',target_kind:`D${i-1}`}]:[]}))};
  const baseFile = resolve(directory,'base.json'); await writeFile(baseFile,JSON.stringify(base));
  const target = resolve(directory,'fixture'); await generateText(baseFile,target,samples);
  const scenarioFile = resolve(target,'scenario.json'), scenario = JSON.parse(await readFile(scenarioFile));
  const load=[];
  for await (const row of rows(scenario.load_input)) {
    const s=row.search; s.kinds=['D0'];
    if (s.relations) {
      for (let i=0;i<s.relations.stages.length;i++) {
        const stage=s.relations.stages[i];
        stage.field='parent'; stage.direction='incoming'; stage.target_kind=`D${stage.input===undefined?1:i+1}`;
      }
    } else s.analytics={fields:[{name:'price',kind:'i64'}],predicates:[],order:[{key:{value:{field:0}}}]};
    // Scores are constant: ES's mixed-kind index and per-kind corpora differ.
    const plan=s.query.plan ?? {nodes:[s.query],root:0};
    s.query={plan:{nodes:[...plan.nodes,{constant_score:plan.root}],root:plan.nodes.length}};
    if (!s.analytics.order.length) s.analytics.order=[{key:{value:{field:1}}}];
    load.push(row);
  }
  scenario.profile='native-join';
  await writeFile(scenario.load_input,load.map(JSON.stringify).join('\n')+'\n');
  await writeFile(scenarioFile,JSON.stringify(scenario,null,2));
  return {scenario:scenarioFile,requests:load.length};
}
export function textQuery(query) {
  if (!query) return {match_all:{}};
  if (query.nodes) query={plan:query};
  if (query.match_all) return {match_all:{}};
  if (query.term) return {term:{[query.term.field]:query.term.value}};
  if (query.plan) {
    const {nodes,root}=query.plan;
    const visit=i=>{
      const n=nodes[i];
      if (n.constant_score!==undefined) return {constant_score:{filter:visit(n.constant_score)}};
      if (n.phrase) return {match_phrase:{[n.phrase.field]:{query:n.phrase.terms.join(' '),slop:0}}};
      if (n.expansion?.kind==='prefix') return {prefix:{[n.expansion.field]:{value:n.expansion.text,rewrite:'constant_score'}}};
      if (n.boolean) {
        const b=n.boolean, result={};
        for (const k of ['must','should','must_not']) if(b[k]?.length) result[k]=b[k].map(visit);
        if (b.should?.length) result.minimum_should_match=b.must?.length?0:1;
        return {bool:result};
      }
      return textQuery(n);
    }; return visit(root);
  }
  throw Error('Unsupported text fixture');
}
export function valueQuery(plan) {
  const nodes=[];
  for(const p of plan?.predicates??[]) {
    if(p.compare) {const c=p.compare, name=plan.fields[c.left.field].name;
      nodes.push(c.op==='eq'?{term:{[name]:c.right.signed}}:{range:{[name]:{[c.op]:c.right.signed}}});
    } else if(p.conjunction) nodes.push({bool:{filter:[nodes[p.conjunction.left],nodes[p.conjunction.right]]}});
    else throw Error('Unsupported value fixture');
  }
  return nodes.at(-1)??{match_all:{}};
}
export function nativeQuery(search) {
  const filters=[{term:{kind:search.kinds[0]}},textQuery(search.query),valueQuery(search.analytics)];
  if(search.relations) {
    const {stages,conditions,root}=search.relations;
    const visit=i=>{
      const c=conditions[i];
      if(c.exists) {
        const s=stages[c.exists.stage], q=[textQuery(s.query),valueQuery(s.values)];
        if(c.exists.where!==undefined) q.push(visit(c.exists.where));
        if(s.direction!=='incoming'||s.field!=='parent') throw Error('Only fixture child traversal supported');
        return {has_child:{type:s.target_kind,score_mode:'none',query:{bool:{filter:q}}}};
      }
      if(c.not!==undefined) return {bool:{must_not:[visit(c.not)]}};
      const b=c.conjunction??c.disjunction;
      return {bool:c.conjunction?{filter:[visit(b.left),visit(b.right)]}:{should:[visit(b.left),visit(b.right)],minimum_should_match:1}};
    }; filters.push(visit(root));
  }
  return {query:{constant_score:{filter:{bool:{filter:filters}}}},size:search.limit,track_total_hits:true,_source:false,sort:[{price:'asc'},{uid:'asc'}],request_cache:false};
}
if(import.meta.url===`file://${process.argv[1]}`) console.log(await generate(process.argv[2],Number(process.argv[3]??20)));
