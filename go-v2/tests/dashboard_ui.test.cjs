const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../embed/share/ui/app.js'), 'utf8');

class Element {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.value = '';
    this._text = '';
    this.hidden = false;
  }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  get childElementCount() { return this.children.length; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this._text = ''; this.children = children; }
  addEventListener() {}
}

function setup() {
  const elements = new Map();
  const context = vm.createContext({
    Node: Element,
    URLSearchParams,
    Date,
    document: {
      createElement: tag => new Element(tag),
      querySelectorAll: () => [],
      getElementById: id => {
        if (!elements.has(id)) elements.set(id, new Element('div'));
        return elements.get(id);
      },
    },
    location: {hash: ''},
    history: {replaceState() {}},
    setInterval() {},
    fetch: () => new Promise(() => {}),
  });
  vm.runInContext(source, context);
  return {run: code => vm.runInContext(code, context), get: id => elements.get(id), context};
}

test('timeline groups adjacent chunks across polls, preserving text and compact tool rows', () => {
  const {run, get} = setup();
  run(`appendTranscript([{ts:'2026-06-05T09:10:11Z',type:'prompt_sent',data:{text:'检查项目'}},
    {ts:'2026-06-05T09:10:12Z',type:'message_chunk',data:{text:''}},
    {ts:'2026-06-05T09:10:12Z',type:'message_chunk',data:{text:'已经'}}]);
    appendTranscript([{ts:'2026-06-05T09:10:13Z',type:'message_chunk',data:{text:'完成。'}},
    {ts:'2026-06-05T09:10:14Z',type:'tool_call',data:{title:'读取 README.md',status:'completed'}}]);`);
  const rows = get('transcript').children;
  assert.equal(rows.length, 3);
  assert.match(rows[0].textContent, /任务指令检查项目/);
  assert.match(rows[1].textContent, /代理回复已经完成。/);
  assert.match(rows[2].textContent, /工具调用读取 README.md · 已完成/);
  assert.match(rows[2].className, /tool-event/);
  assert.doesNotMatch(get('transcript').textContent, /"data"|"type"/);
});

test('timeline reads nested provider text, error events and hostile text as text only', () => {
  const {run, get} = setup();
  run(`appendTranscript([{type:'message_chunk',data:{payload:{item:{text:'<img src=x onerror=alert(1)>'}}}},
    {type:'error',data:{text:'请求失败'}},{type:'unknown_event',data:{}}]);`);
  assert.match(get('transcript').textContent, /<img src=x onerror=alert\(1\)>/);
  assert.equal(get('transcript').children[0].children[1].children.length, 0);
  assert.match(get('transcript').textContent, /错误请求失败/);
  assert.match(get('transcript').textContent, /unknown_event事件已记录/);
});

test('timeline renders Antigravity step and top-level text deltas across polls', () => {
  const {run, get} = setup();
  run(`appendTranscript([{type:'message_chunk',data:{payload:{event:'step_update',step_update:{
    step_type:'agent_response',text_delta:'Git rebase '}}}}]);
    appendTranscript([{type:'message_chunk',data:{payload:{text_delta:'rewrites '}}},
      {type:'message_chunk',data:{payload:{delta:'history.'}}},
      {type:'message_chunk',data:{payload:{step_update:{text_delta:''}}}}]);`);
  assert.equal(get('transcript').children.length, 1);
  assert.match(get('transcript').textContent, /代理回复Git rebase rewrites history\./);
  assert.doesNotMatch(get('transcript').textContent, /事件已记录|text_delta|payload/);
});

test('metadata renders labeled values and pills, hiding empty remote/file fields', () => {
  const {run, get} = setup();
  run(`renderMetadata({agent:'fake',status:'completed',task_id:'task_1',session_id:'session_1',
    model:'big-pickle',elapsed_sec:0,remote:{},files_changed:[]});`);
  assert.match(get('detail-meta').textContent, /模型big-pickle/);
  assert.match(get('detail-meta').textContent, /耗时0 秒/);
  assert.doesNotMatch(get('detail-meta').textContent, /远程|变更文件|交付状态|\{\}|\[\]/);
  run(`renderMetadata({status:'failed',error:'执行失败',remote:{url:'https://example.invalid/run',branches:['fix/ui']},
    files_changed:['app.js'],callback_delivery:{status:'failed',error:'拒绝连接'}});`);
  assert.match(get('detail-meta').textContent, /回调错误拒绝连接/);
  assert.match(get('detail-meta').textContent, /远程地址https:\/\/example.invalid\/run/);
  assert.match(get('detail-meta').textContent, /变更文件app.js/);
  assert.match(get('detail-meta').textContent, /错误执行失败/);
});

test('gateway uses workspace list, audit columns and outcome pills instead of JSON', () => {
  const {run, get} = setup();
  run(`snapshot.remote={enabled:true,require_approval:true,public_url:'',agents:['fake'],workspaces:{project:'/repo'}};
    snapshot.audit=[{timestamp:'2026-06-05T09:10:11Z',token_id:'123abc',remote_ip:'127.0.0.1',
      route:'/v1/tasks',agent:'fake',workspace:'project',outcome:'awaiting_approval'}]; renderGateway();`);
  assert.match(get('gateway-status').textContent, /网关状态已启用/);
  assert.match(get('gateway-status').textContent, /project→\/repo/);
  const table = get('audit').children[0];
  assert.equal(table.tagName, 'table');
  assert.equal(table.children[0].children[0].children.length, 7);
  assert.match(table.textContent, /123abc127.0.0.1\/v1\/tasksfakeproject等待审批/);
  assert.doesNotMatch(table.textContent, /"outcome"|"workspace"/);
  run(`snapshot.audit=[{timestamp:'2026-06-05T09:10:11Z',outcome:'invalid or expired token'}]; renderAudit();`);
  assert.equal(get('audit').children[0].children[0].children[0].children.length, 2);
  assert.match(get('audit').textContent, /凭据无效或过期/);
});

test('empty gateway, approvals, audit and task list have quiet designed states', () => {
  const {run, get} = setup();
  run(`snapshot.remote={enabled:false,require_approval:false,public_url:'',agents:[],workspaces:{}};
    renderGateway(); renderTasks();`);
  assert.match(get('gateway-status').textContent, /未启用/);
  assert.match(get('gateway-status').textContent, /命名工作区未配置/);
  assert.equal(get('audit').textContent, '暂无审计记录');
  assert.equal(get('approvals').textContent, '暂无待审批调用');
  assert.match(get('tasks').textContent, /暂无匹配的任务/);
  assert.equal(run('delivery({})'), '');
  assert.equal(run("delivery({caller_delivery:{status:'delivered'}})"), '通知 · 已送达');
});

test('unresolvable workspaces are explicitly unavailable in the gateway', () => {
  const {run, get} = setup();
  run(`snapshot.remote={enabled:false,require_approval:false,public_url:'',agents:[],workspaces:{loop:null}}; renderGateway();`);
  assert.match(get('gateway-status').textContent, /loop→路径不可用（无法解析）/);
});

test('API errors remain visible and expired authentication stops refresh', async () => {
  const {run, get, context} = setup();
  context.fetch = async () => ({ok: false, status: 401, json: async () => ({ok: false, error: '登录已过期'})});
  run('authenticated = true');
  const error = await run("api('/ui/data').catch(error => { notice(error.message, true); return error.message; })");
  assert.equal(error, '登录已过期');
  assert.equal(get('notice').className, 'error');
  assert.equal(run('authenticated'), false);
});

// --- Regression tests for the 3 v2 UI field contract fixes ---

test('loadResult consumes result_text and result_total_chars with flat top-level fields (not data.chunk/total_chars/fresh.task)', async () => {
  const {run, get, context} = setup();
  const responses = [
    {
      ok: true,
      task_id: 'task_42',
      session_id: 'sess_7',
      agent: 'codex',
      status: 'completed',
      model: 'gpt-5',
      elapsed_sec: 12,
      result_text: 'part-1-',
      result_total_chars: 13,
      next_cursor: 7,
      has_more: true,
      // Legacy mismatched fields intentionally set to trap regressions:
      chunk: 'WRONG_CHUNK',
      total_chars: 999,
      task: {agent: 'WRONG_NESTED'},
    },
    {
      ok: true,
      task_id: 'task_42',
      session_id: 'sess_7',
      agent: 'codex',
      status: 'completed',
      model: 'gpt-5',
      elapsed_sec: 12,
      result_text: 'part-2',
      result_total_chars: 13,
      next_cursor: null,
      has_more: false,
    },
  ];
  let idx = 0;
  context.fetch = async url => {
    if (url === '/ui/data') return {ok: true, status: 200, json: async () => ({ok: true, tasks: [], remote: {workspaces: {}, agents: []}, approvals: [], audit: []})};
    if (url === '/v1/sessions') return {ok: true, status: 200, json: async () => ({ok: true, sessions: []})};
    if (url.includes('/transcript')) return {ok: true, status: 200, json: async () => ({ok: true, events: [], has_more: false})};
    return {ok: true, status: 200, json: async () => responses[idx++]};
  };
  run("authenticated = true; page = 'detail'; selected = {task_id: 'task_42', session_id: 'sess_7'};");

  await run('loadResult(false)');
  assert.equal(get('result').textContent, 'part-1-');
  assert.equal(get('more-result').hidden, false);
  assert.equal(get('more-result').textContent, '加载更多结果（7 / 13）');
  assert.match(get('detail-meta').textContent, /代理codex/);
  assert.doesNotMatch(get('detail-meta').textContent, /WRONG_NESTED/);

  await run('loadResult(true)');
  assert.equal(get('result').textContent, 'part-1-part-2');
  assert.equal(get('more-result').hidden, true);
  assert.equal(get('more-result').textContent, '加载更多结果');

  // H27 regression: background refresh() on detail page must NOT overwrite paginated/terminal result back to page 1.
  await run('refresh()');
  assert.equal(get('result').textContent, 'part-1-part-2');
  assert.equal(idx, 2);
});

test('approval cards render item.workspace (not legacy item.cwd)', () => {
  const {run, get} = setup();
  run(`snapshot.remote={enabled:true,require_approval:true,public_url:'https://demo.trycloudflare.com',agents:['codex'],workspaces:{app:'/srv/app'}};
    snapshot.approvals=[{approval_id:'apr_1',agent:'codex',workspace:'app',cwd:'WRONG_CWD',message:'run tests'}];
    snapshot.audit=[];
    renderGateway();`);
  const text = get('approvals').textContent;
  assert.match(text, /codex → app/);
  assert.doesNotMatch(text, /WRONG_CWD/);
  assert.equal(get('approval-count').textContent, '1');
});

test('embedded app.js contains zero references to legacy mismatched field names', () => {
  assert.doesNotMatch(source, /\bdata\.chunk\b/);
  assert.doesNotMatch(source, /\bdata\.total_chars\b/);
  assert.doesNotMatch(source, /\bitem\.cwd\b/);
  assert.doesNotMatch(source, /\bfresh\.task\b/);
});

// --- Regression tests for M7, M19, L12 UI fixes ---

test('M7: login stores csrf_token and sends it in X-Agent-Bridge-UI, clearing on 401', async () => {
  const {run, context} = setup();
  const seenHeaders = [];
  context.fetch = async (url, opts) => {
    seenHeaders.push({url, header: opts.headers['X-Agent-Bridge-UI']});
    if (url === '/ui/login') return {ok: true, status: 200, json: async () => ({ok: true, csrf_token: 'rand-csrf-123'})};
    if (url === '/ui/data') return {ok: true, status: 200, json: async () => ({ok: true, tasks: [], remote: {workspaces: {}, agents: []}, approvals: [], audit: []})};
    return {ok: false, status: 401, json: async () => ({ok: false, error: 'expired'})};
  };
  await run("(async () => { const r = await api('/ui/login', {code: 'c1'}); csrfToken = r.csrf_token; authenticated = true; await api('/ui/data'); })()");
  assert.equal(seenHeaders[0].header, '1');
  assert.equal(seenHeaders[1].header, 'rand-csrf-123');
  await assert.rejects(() => run("api('/v1/sessions')"));
  assert.equal(run('csrfToken'), '');
  assert.equal(run('authenticated'), false);
});

test('M19: ACP v2 message_chunk with message_id replaces text instead of concatenating, and missing event.type does not throw', () => {
  const {run, get} = setup();
  run(`appendTranscript([
    {ts:'2026-06-05T09:10:11Z',type:'message_chunk',data:{message_id:'m1',text:'hello'}},
    {ts:'2026-06-05T09:10:12Z',type:'message_chunk',data:{message_id:'m1',text:'hello world'}},
    {ts:'2026-06-05T09:10:13Z',data:{text:'untyped event'}}
  ]);`);
  const rows = get('transcript').children;
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /代理回复hello world$/);
  assert.doesNotMatch(rows[0].textContent, /hellohello/);
  assert.match(rows[1].textContent, /运行日志untyped event/);
});

test('L12: renders files_outside_cwd, tool_info.name, and sending/ok labels', () => {
  const {run, get} = setup();
  run(`appendTranscript([{type:'tool_call',data:{tool_info:{name:'write_to_file'},status:'ok'}}]);
    renderMetadata({status:'completed',files_outside_cwd:['/etc/hosts'],callback_delivery:{status:'sending'}});`);
  assert.match(get('transcript').textContent, /write_to_file · 正常/);
  assert.match(get('detail-meta').textContent, /工作区外变更文件\/etc\/hosts/);
  assert.match(get('detail-meta').textContent, /回调 · 发送中/);
});
