'use strict';
// Read-only, exact one-shot qualification of the recovery route. V13 is unchanged.
const OWNER='ericson-j-santos', REPO='desktop-pc24x7-runtime';
const BRANCH='recovery/ollama-timeout-prevalidation-47708622531';
const BASE='1ae2773bea5ffc8dba603d8ae3c07137ce345017';
const PARENT='6a89c8052cbfe14e865621c3a91429249ba194ca';
const RULES='58dcd4200f412a866278027ba9e433439a03f3b3';
const GATEWAY='daf11dd4063ba6299ffba5662c96f13c7015ba84';
const PATHS={
  '.gitattributes':'modified',
  '.github/workflows/ollama-cpu-pilot-dev.yml':'modified',
  'scripts/reqsys_ollama_gateway/capacity_boundary.py':'added',
  'scripts/reqsys_ollama_gateway/runtime_capacity_provider.py':'added',
  'scripts/reqsys_ollama_gateway/recovery_activation.py':'added',
  'scripts/reqsys_ollama_gateway/native_recovery_ports.py':'added',
  'scripts/qualify_ollama_recovery_binding.py':'added',
  'tests/test_native_recovery_ports.py':'added',
  'tests/test_qualify_ollama_recovery_binding.py':'added',
  'scripts/ollama_recovery_admission.cjs':'added',
  'tests/test_ollama_recovery_admission.cjs':'added',
};
const body=sha=>`TODO39_NATIVE_RECOVERY_QUALIFICATION_V1 ${sha}\nHomologacao DEV isolada da vinculacao, somente leitura da reserva existente, zero inferencia; sem instalar, iniciar servico, alterar ACL, descarregar modelo, merge ou deploy.`;
function need(ok){if(!ok)throw Error('TODO39_NATIVE_RECOVERY_ADMISSION_REJECTED')}
async function admit(github,context,env,now=Date.now()){
  const {sha}=context, input=context.payload.inputs||{};
  const run=Number(env.GITHUB_RUN_ID), id=Number(input.recovery_approval_comment_id);
  need(context.eventName==='workflow_dispatch'&&context.actor===OWNER&&env.GITHUB_TRIGGERING_ACTOR===OWNER&&
    env.GITHUB_RUN_ATTEMPT==='1'&&context.repo.owner===OWNER&&context.repo.repo===REPO&&
    context.payload.repository?.id===1383805412&&context.payload.sender?.id===60470500&&
    context.ref==='refs/heads/'+BRANCH&&input.mode==='recovery-qualify'&&
    /^[0-9a-f]{40}$/.test(sha)&&input.candidate_sha===sha&&sha!==PARENT&&
    /^[1-9][0-9]{0,15}$/.test(String(input.recovery_approval_comment_id))&&Number.isSafeInteger(id)&&
    /^[1-9][0-9]{0,15}$/.test(String(env.GITHUB_RUN_ID))&&Number.isSafeInteger(run)&&run===context.runId);
  const a={owner:OWNER,repo:REPO};
  const b=async(repo,branch)=> (await github.rest.repos.getBranch({owner:OWNER,repo,branch})).data;
  const [main,rules,gateway,ref,issue,approval,commit,runs]=await Promise.all([
    b(REPO,'main'),b('chatgpt-operational-rules','main'),b('reqsys-ollama-local-gateway','main'),b(REPO,BRANCH),
    github.rest.issues.get({...a,issue_number:31}).then(x=>x.data),
    github.rest.issues.getComment({...a,comment_id:id}).then(x=>x.data),
    github.rest.repos.getCommit({...a,ref:sha}).then(x=>x.data),
    github.rest.actions.listWorkflowRuns({...a,workflow_id:'ollama-cpu-pilot-dev.yml',branch:BRANCH,head_sha:sha,event:'workflow_dispatch',per_page:100}).then(x=>x.data),
  ]);
  const age=now-Date.parse(approval.created_at);
  need(main.commit.sha===BASE&&rules.commit.sha===RULES&&gateway.commit.sha===GATEWAY&&ref.commit.sha===sha&&ref.protected===false&&
    issue.number===31&&issue.state==='open'&&!issue.locked&&!issue.pull_request&&
    approval.id===id&&approval.user?.id===60470500&&approval.user?.login===OWNER&&approval.author_association==='OWNER'&&
    approval.issue_url===`https://api.github.com/repos/${OWNER}/${REPO}/issues/31`&&approval.body===body(sha)&&
    approval.created_at===approval.updated_at&&Number.isFinite(age)&&age>=0&&age<=1800000&&
    commit.sha===sha&&commit.parents?.length===1&&commit.parents[0].sha===PARENT&&
    commit.files?.length===Object.keys(PATHS).length&&new Set(commit.files.map(x=>x.filename)).size===Object.keys(PATHS).length&&
    commit.files.every(f=>Object.hasOwn(PATHS,f.filename)&&PATHS[f.filename]===f.status));
  const row=runs.workflow_runs?.[0];
  need(runs.total_count===1&&runs.workflow_runs.length===1&&row.id===run&&row.head_sha===sha&&
    row.head_branch===BRANCH&&row.event==='workflow_dispatch'&&row.run_attempt===1&&row.actor?.id===60470500&&
    row.status==='in_progress');
  return {rules_sha:RULES,source_sha:sha,request_comment_id:id,run_id:run};
}
module.exports={admit,body,PATHS,BASE,PARENT,RULES,GATEWAY,OWNER,REPO,BRANCH};
