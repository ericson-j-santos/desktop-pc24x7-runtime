'use strict';
const {test}=require('node:test'), assert=require('node:assert/strict');
const m=require('../scripts/ollama_recovery_admission.cjs');
const sha='a'.repeat(40), now=Date.parse('2026-12-08T10:00:00Z'), date='2026-12-08T09:55:00Z';
function fixture(){
 const ctx={eventName:'workflow_dispatch',actor:m.OWNER,repo:{owner:m.OWNER,repo:m.REPO},ref:'refs/heads/'+m.BRANCH,sha,runId:123,payload:{repository:{id:1383805412},sender:{id:60470500},inputs:{mode:'recovery-qualify',candidate_sha:sha,recovery_approval_comment_id:'456'}}};
 const env={GITHUB_RUN_ID:'123',GITHUB_RUN_ATTEMPT:'1',GITHUB_TRIGGERING_ACTOR:m.OWNER};
 const data={main:{commit:{sha:m.BASE}},rules:{commit:{sha:m.RULES}},gateway:{commit:{sha:m.GATEWAY}},branch:{commit:{sha},protected:false},issue:{number:31,state:'open',locked:false},approval:{id:456,user:{id:60470500,login:m.OWNER},author_association:'OWNER',issue_url:`https://api.github.com/repos/${m.OWNER}/${m.REPO}/issues/31`,body:m.body(sha),created_at:date,updated_at:date},commit:{sha,parents:[{sha:m.PARENT}],files:Object.entries(m.PATHS).map(([filename,status])=>({filename,status}))},runs:{total_count:1,workflow_runs:[{id:123,head_sha:sha,head_branch:m.BRANCH,event:'workflow_dispatch',run_attempt:1,actor:{id:60470500},status:'in_progress'}]}};
 const github={rest:{repos:{getBranch:async({repo,branch})=>({data:branch===m.BRANCH?data.branch:repo===m.REPO?data.main:repo==='chatgpt-operational-rules'?data.rules:data.gateway}),getCommit:async()=>({data:data.commit})},issues:{get:async()=>({data:data.issue}),getComment:async()=>({data:data.approval})},actions:{listWorkflowRuns:async()=>({data:data.runs})}}};
 return {ctx,env,data,github};
}
test('valid one-shot scope',async()=>{const f=fixture();assert.deepEqual(await m.admit(f.github,f.ctx,f.env,now),{rules_sha:m.RULES,source_sha:sha,request_comment_id:456,run_id:123})});
for(const [name,mutate] of Object.entries({
 'wrong actor':f=>f.ctx.actor='other', 'wrong host repository':f=>f.ctx.payload.repository.id=1,
 'wrong phase':f=>f.ctx.payload.inputs.mode='smoke','retry':f=>f.env.GITHUB_RUN_ATTEMPT='2',
 'stale approval':f=>{f.data.approval.created_at=f.data.approval.updated_at='2026-12-08T08:00:00Z'},
 'edited approval':f=>f.data.approval.updated_at='2026-12-08T09:56:00Z',
 'wrong approval body':f=>f.data.approval.body='generic', 'wrong main':f=>f.data.main.commit.sha='b'.repeat(40),
 'wrong gateway':f=>f.data.gateway.commit.sha='b'.repeat(40),'wrong parent':f=>f.data.commit.parents[0].sha='b'.repeat(40),
 'extra path':f=>f.data.commit.files.push({filename:'secret',status:'added'}),
 'replay':f=>f.data.runs.total_count=2,'different run':f=>f.data.runs.workflow_runs[0].id=999,
 'wrong sha':f=>f.ctx.payload.inputs.candidate_sha='b'.repeat(40), 'branch protection':f=>f.data.branch.protected=true,
}))test(name,async()=>{const f=fixture();mutate(f);await assert.rejects(m.admit(f.github,f.ctx,f.env,now),/ADMISSION_REJECTED/)});
