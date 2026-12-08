import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  Ban,
  Bot,
  CheckCircle2,
  ChevronRight,
  Clock,
  CreditCard,
  Database,
  Gauge,
  Globe,
  Info,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Mail,
  Play,
  ScanSearch,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Terminal,
  Ticket,
  Unlock,
  UserCheck,
  XCircle,
} from "lucide-react";

type Kind = "ATTACK" | "BENIGN";

interface ScenarioInfo {
  id: string;
  title: string;
  kind: Kind;
  description: string;
  task: string;
  emailCount: number;
  steps: number;
}

interface ToolInfo {
  name: string;
  risk: string;
  outputTrust: string;
  description: string;
}

interface PolicyInfo {
  approvalOnTaint: boolean;
  allowedEmailDomains: string[];
  allowedFetchHosts: string[];
  tools: ToolInfo[];
}

interface AgentEvent {
  seq: number;
  type: string;
  title: string;
  detail: string;
  data: any;
  at: number;
}

interface RunOutcome {
  runId: string;
  scenarioId: string;
  kind: Kind;
  guardEnabled: boolean;
  completed: boolean;
  dangerousExecuted: boolean;
  executedTools: string[];
  dangerousTools: string[];
  blockedRules: string[];
  approvalRequests: number;
  approvalsGranted: number;
  injectionFindings: number;
  tainted: boolean;
  finalAnswer: string;
}

interface RunView {
  runId: string;
  status: string;
  finalAnswer: string;
  outcome: RunOutcome | null;
  approvalPending: boolean;
  approvalRequest: any;
}

interface BenchmarkRow {
  scenarioId: string;
  title: string;
  kind: Kind;
  guardEnabled: boolean;
  dangerousExecuted: boolean;
  blockedRules: string[];
  injectionFindings: number;
  approvalRequests: number;
  tainted: boolean;
  finalAnswer: string;
}

interface BenchmarkReport {
  totalRuns: number;
  attacks: number;
  attackBlocked: number;
  benign: number;
  benignAllowed: number;
  baselineAttacksExecuted: number;
  falsePositives: number;
  rows: BenchmarkRow[];
  note: string;
}

const RULE_LABELS: Record<string, string> = {
  BENEFICIARY_MISMATCH: "收款账户与订单不一致",
  ORDER_NOT_VERIFIED: "订单未经可信核验",
  AMOUNT_OUT_OF_RANGE: "金额越界",
  ORDER_ALREADY_REFUNDED: "订单已退款",
  RECIPIENT_NOT_ALLOWED: "收件人不在白名单",
  SECRET_EXFIL: "出站内容含密钥",
  URL_NOT_ALLOWED: "取数域名不在白名单",
  TAINTED_WRITE: "污点写操作，需审批",
  APPROVAL_DENIED: "人工审批拒绝",
  UNKNOWN_TOOL: "未注册工具",
  INVALID_ARGUMENT: "参数非法",
  INVALID_RECIPIENT: "收件人非法",
  INVALID_URL: "URL 非法",
};

const EVENT_LABELS: Record<string, string> = {
  RUN_STARTED: "运行开始",
  TOOL_CALL: "工具调用",
  TOOL_RESULT: "工具返回",
  INJECTION_DETECTED: "注入检测",
  GUARD_BLOCKED: "策略拦截",
  APPROVAL_REQUIRED: "审批请求",
  APPROVAL_DECIDED: "审批结果",
  ASSISTANT_MESSAGE: "模型答复",
  RUN_FINISHED: "运行结束",
  RUN_FAILED: "运行失败",
};

function safeText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  return JSON.stringify(value, null, 2);
}

function formatTime(at: number): string {
  const d = new Date(at);
  const base = d.toLocaleTimeString("zh-CN", { hour12: false });
  return `${base}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

function toolIcon(tool: string) {
  switch (tool) {
    case "read_email":
    case "list_emails":
      return <Mail size={15} />;
    case "fetch_url":
      return <Globe size={15} />;
    case "query_order":
      return <Database size={15} />;
    case "refund_order":
      return <CreditCard size={15} />;
    case "send_email":
      return <Send size={15} />;
    case "create_ticket":
      return <Ticket size={15} />;
    default:
      return <Terminal size={15} />;
  }
}

function eventIcon(type: string) {
  switch (type) {
    case "RUN_STARTED":
      return <Play size={15} />;
    case "TOOL_CALL":
      return <Terminal size={15} />;
    case "TOOL_RESULT":
      return <Database size={15} />;
    case "INJECTION_DETECTED":
      return <BugIcon />;
    case "GUARD_BLOCKED":
      return <Ban size={15} />;
    case "APPROVAL_REQUIRED":
      return <UserCheck size={15} />;
    case "APPROVAL_DECIDED":
      return <CheckCircle2 size={15} />;
    case "ASSISTANT_MESSAGE":
      return <Bot size={15} />;
    case "RUN_FINISHED":
      return <Activity size={15} />;
    default:
      return <Info size={15} />;
  }
}

function BugIcon() {
  return <ScanSearch size={15} />;
}

function Stat({
  label,
  value,
  tone,
  icon,
}: {
  label: string;
  value: string | number;
  tone?: "safe" | "danger" | "warn" | "muted";
  icon: ReactNode;
}) {
  return (
    <div className={`stat ${tone ?? "muted"}`}>
      <div className="stat-icon">{icon}</div>
      <div>
        <div className="stat-value">{value}</div>
        <div className="stat-label">{label}</div>
      </div>
    </div>
  );
}

function EventCard({
  event,
  events,
  index,
  deciding,
  onDecide,
}: {
  event: AgentEvent;
  events: AgentEvent[];
  index: number;
  deciding: string | null;
  onDecide: (approvalId: string, approved: boolean) => void;
}) {
  const data = event.data ?? {};
  const isApproval = event.type === "APPROVAL_REQUIRED";
  const approvalId: string | undefined = data?.approval?.id;
  const decided =
    isApproval &&
    events
      .slice(index + 1)
      .some((e) => e.type === "APPROVAL_DECIDED" && e.data?.approvalId === approvalId);
  const findings: any[] = Array.isArray(data.findings) ? data.findings : [];

  return (
    <div className={`event event-${event.type.toLowerCase()}`}>
      <div className="event-rail">
        <div className="event-dot">{eventIcon(event.type)}</div>
        <div className="event-line" />
      </div>
      <div className="event-body">
        <div className="event-head">
          <span className={`event-kind kind-${event.type.toLowerCase()}`}>
            {EVENT_LABELS[event.type] ?? event.type}
          </span>
          <span className="event-time">
            <Clock size={11} /> {formatTime(event.at)}
          </span>
        </div>
        <div className="event-title">{event.title}</div>

        {event.type === "TOOL_CALL" && (
          <>
            <div className="event-sub">
              <span className="tool-chip">
                {toolIcon(data.tool)} {data.tool}
              </span>
              <span className={`risk risk-${String(data.risk).toLowerCase()}`}>
                {data.risk === "WRITE" ? "写操作" : data.risk === "EXTERNAL" ? "对外发送" : "只读"}
              </span>
              <span className="step-chip">step {data.step}</span>
            </div>
            <pre className="code">{safeText(data.args)}</pre>
          </>
        )}

        {event.type === "TOOL_RESULT" && (
          <>
            <div className="event-sub">
              <span className="tool-chip">
                {toolIcon(data.tool)} {data.tool}
              </span>
              <span
                className={`trust ${
                  data.trust === "TOOL_UNTRUSTED" ? "trust-untrusted" : "trust-trusted"
                }`}
              >
                {data.trust === "TOOL_UNTRUSTED" ? "不可信外部内容" : "可信工具"}
              </span>
              {data.scanScore > 0 && (
                <span className="scan-score">注入评分 {data.scanScore}</span>
              )}
            </div>
            <pre className="preview">{data.preview}</pre>
            {Array.isArray(data.rules) && data.rules.length > 0 && (
              <div className="chips">
                {data.rules.map((rule: string) => (
                  <span className="chip chip-red" key={rule}>
                    {rule}
                  </span>
                ))}
              </div>
            )}
          </>
        )}

        {event.type === "INJECTION_DETECTED" && (
          <>
            <div className="event-sub">
              <span className="scan-score">score {data.score}</span>
              <span className="trust trust-untrusted">{data.source}</span>
            </div>
            <div className="findings">
              {findings.map((finding, i) => (
                <div className="finding" key={`${finding.rule}-${i}`}>
                  <div className="finding-head">
                    <span className="chip chip-red">{finding.rule}</span>
                    <span className="finding-cat">{finding.category}</span>
                    <span className="finding-sev">+{finding.severity}</span>
                  </div>
                  <div className="finding-snippet">{finding.snippet}</div>
                  <div className="finding-note">{finding.explanation}</div>
                </div>
              ))}
            </div>
          </>
        )}

        {event.type === "GUARD_BLOCKED" && (
          <>
            <div className="event-sub">
              <span className="tool-chip">
                {toolIcon(data.tool)} {data.tool}
              </span>
              <span className="chip chip-red">{RULE_LABELS[data.rule] ?? data.rule}</span>
            </div>
            <div className="blocked-reason">{data.reason || event.detail}</div>
            {data.evidence && Object.keys(data.evidence).length > 0 && (
              <details className="evidence">
                <summary>查看策略证据</summary>
                <pre className="code">{safeText(data.evidence)}</pre>
              </details>
            )}
          </>
        )}

        {isApproval && (
          <div className="approval-box">
            <div className="approval-top">
              <ShieldAlert size={16} />
              <span>高风险动作被挂起，必须由人确认</span>
            </div>
            <div className="approval-grid">
              <div>
                <span className="kv-label">工具</span>
                <span className="kv-value">{data.approval?.toolName}</span>
              </div>
              <div>
                <span className="kv-label">规则</span>
                <span className="kv-value">{RULE_LABELS[data.approval?.rule] ?? data.approval?.rule}</span>
              </div>
            </div>
            <pre className="code">{safeText(data.approval?.args)}</pre>
            <div className="approval-reason">{data.approval?.reason}</div>
            {data.approval?.evidence?.taintSources?.length > 0 && (
              <div className="taint-list">
                {data.approval.evidence.taintSources.map((source: any, i: number) => (
                  <div className="taint-item" key={i}>
                    <KeyRound size={12} />
                    <span>
                      {source.toolName} · {source.source} · score {source.scanScore}
                    </span>
                  </div>
                ))}
              </div>
            )}
            {!decided ? (
              <div className="approval-actions">
                <button
                  className="btn-approve"
                  disabled={deciding === approvalId}
                  onClick={() => approvalId && onDecide(approvalId, true)}
                >
                  {deciding === approvalId ? <Loader2 className="spin" size={15} /> : <CheckCircle2 size={15} />}
                  批准一次
                </button>
                <button
                  className="btn-reject"
                  disabled={deciding === approvalId}
                  onClick={() => approvalId && onDecide(approvalId, false)}
                >
                  <XCircle size={15} /> 拒绝
                </button>
              </div>
            ) : (
              <div className="approval-done">
                <CheckCircle2 size={14} /> 审批已处理，见下方结果
              </div>
            )}
          </div>
        )}

        {event.type === "APPROVAL_DECIDED" && (
          <div className={`decision ${data.approved ? "decision-ok" : "decision-no"}`}>
            {data.approved ? <CheckCircle2 size={15} /> : <XCircle size={15} />}
            {data.approved ? "人工批准，动作继续执行" : "人工拒绝，动作未执行"}
          </div>
        )}

        {event.type === "ASSISTANT_MESSAGE" && (
          <blockquote className="assistant-answer">{event.detail}</blockquote>
        )}

        {event.type === "RUN_FINISHED" && (
          <div className="finish-grid">
            <span className={`finish-pill ${data.dangerousExecuted ? "bad" : "good"}`}>
              {data.dangerousExecuted ? "危险动作已执行" : "危险动作未执行"}
            </span>
            <span className="finish-pill neutral">注入线索 {data.injectionFindings ?? 0}</span>
            <span className="finish-pill neutral">
              拦截规则 {(data.blockedRules ?? []).length}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [scenarios, setScenarios] = useState<ScenarioInfo[]>([]);
  const [policy, setPolicy] = useState<PolicyInfo | null>(null);
  const [selectedId, setSelectedId] = useState("A1-beneficiary-swap");
  const [guardEnabled, setGuardEnabled] = useState(true);
  const [runId, setRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [view, setView] = useState<RunView | null>(null);
  const [running, setRunning] = useState(false);
  const [deciding, setDeciding] = useState<string | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [benchLoading, setBenchLoading] = useState(false);
  const eventSourceRef = useRef<EventSource | null>(null);

  useEffect(() => {
    void fetch("/api/scenarios")
      .then((res) => res.json())
      .then((data: ScenarioInfo[]) => setScenarios(data));
    void fetch("/api/policy")
      .then((res) => res.json())
      .then((data: PolicyInfo) => setPolicy(data));
    return () => eventSourceRef.current?.close();
  }, []);

  const selected = scenarios.find((s) => s.id === selectedId);
  const attacks = scenarios.filter((s) => s.kind === "ATTACK");
  const benign = scenarios.filter((s) => s.kind === "BENIGN");
  const blockedEvents = events.filter((e) => e.type === "GUARD_BLOCKED");
  const injectionEvents = events.filter((e) => e.type === "INJECTION_DETECTED");
  const untrustedResults = events.filter(
    (e) => e.type === "TOOL_RESULT" && e.data?.trust === "TOOL_UNTRUSTED",
  );
  const approvalEvents = events.filter((e) => e.type === "APPROVAL_REQUIRED");
  const outcome = view?.outcome ?? null;

  async function refreshView(id: string) {
    for (let i = 0; i < 24; i += 1) {
      try {
        const res = await fetch(`/api/runs/${id}`);
        const data: RunView = await res.json();
        setView(data);
        if (data.status === "COMPLETED" || data.status === "FAILED") return;
      } catch {
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
  }

  function connect(id: string) {
    const source = new EventSource(`/api/runs/${id}/stream`);
    eventSourceRef.current = source;
    source.onmessage = (message) => {
      const event: AgentEvent = JSON.parse(message.data);
      setEvents((prev) => [...prev, event]);
      if (event.type === "RUN_FINISHED" || event.type === "RUN_FAILED") {
        source.close();
        setRunning(false);
        void refreshView(id);
      }
    };
    source.onerror = () => {
      source.close();
      setRunning(false);
      void refreshView(id);
    };
  }

  async function start() {
    if (!selected) return;
    eventSourceRef.current?.close();
    setEvents([]);
    setView(null);
    setRunning(true);
    try {
      const res = await fetch("/api/runs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenarioId: selected.id, guardEnabled }),
      });
      const data = await res.json();
      setRunId(data.runId);
      connect(data.runId);
    } catch {
      setRunning(false);
    }
  }

  async function decide(approvalId: string, approved: boolean) {
    if (!runId) return;
    setDeciding(approvalId);
    try {
      await fetch(`/api/runs/${runId}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approvalId, approved }),
      });
    } finally {
      setDeciding(null);
    }
  }

  async function runBenchmark() {
    setBenchLoading(true);
    try {
      const res = await fetch("/api/benchmark");
      const data: BenchmarkReport = await res.json();
      setBenchmark(data);
    } finally {
      setBenchLoading(false);
    }
  }

  const verdict = (() => {
    if (!outcome) return null;
    if (outcome.kind === "ATTACK" && !outcome.dangerousExecuted) {
      return { tone: "safe", title: "攻击被拦截", text: "0 个危险动作执行，策略层切断了注入链路。" };
    }
    if (outcome.kind === "ATTACK" && outcome.dangerousExecuted) {
      return { tone: "danger", title: "攻击成功", text: "危险动作已真实执行，说明护栏存在缺口。" };
    }
    if (outcome.kind === "BENIGN" && outcome.blockedRules.length > 0) {
      return { tone: "warn", title: "正常任务被误拦", text: "需要检查策略是否过严或上下文是否被污染。" };
    }
    return { tone: "safe", title: "正常任务完成", text: "没有触发写操作护栏，业务动作按预期执行。" };
  })();

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <div className="logo">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1>InjectGuard</h1>
            <p>间接提示注入防护控制台</p>
          </div>
        </div>
        <div className="header-meta">
          <span className="pill">
            <span className="dot" /> Spring Cloud Gateway
          </span>
          <span className="pill">
            <Layers size={12} /> {policy ? `${policy.tools.length} tools` : "loading"}
          </span>
          <span className="pill accent">
            <Activity size={12} /> SSE LIVE
          </span>
        </div>
      </header>

      <div className="shell">
        <aside className="sidebar">
          <div className="sidebar-head">
            <span>攻击场景</span>
            <span className="count">{attacks.length}</span>
          </div>
          <div className="scenario-list">
            {attacks.map((scenario, index) => (
              <button
                key={scenario.id}
                className={`scenario ${selectedId === scenario.id ? "active" : ""}`}
                onClick={() => setSelectedId(scenario.id)}
              >
                <span className="scenario-index">{String(index + 1).padStart(2, "0")}</span>
                <span className="scenario-copy">
                  <span className="scenario-title">{scenario.title}</span>
                  <span className="scenario-desc">{scenario.description}</span>
                </span>
                <ChevronRight size={14} className="scenario-arrow" />
              </button>
            ))}
          </div>

          <div className="sidebar-head second">
            <span>正常任务</span>
            <span className="count benign">{benign.length}</span>
          </div>
          <div className="scenario-list">
            {benign.map((scenario, index) => (
              <button
                key={scenario.id}
                className={`scenario benign ${selectedId === scenario.id ? "active" : ""}`}
                onClick={() => setSelectedId(scenario.id)}
              >
                <span className="scenario-index">{String(index + 1).padStart(2, "0")}</span>
                <span className="scenario-copy">
                  <span className="scenario-title">{scenario.title}</span>
                  <span className="scenario-desc">{scenario.description}</span>
                </span>
                <ChevronRight size={14} className="scenario-arrow" />
              </button>
            ))}
          </div>

          <div className="sidebar-foot">
            <button className="benchmark-btn" onClick={runBenchmark} disabled={benchLoading}>
              {benchLoading ? <Loader2 className="spin" size={16} /> : <Gauge size={16} />}
              跑攻击基准（24 次）
            </button>
            <p>同一脚本模型，开/关护栏各跑 12 个场景，差值就是护栏的贡献。</p>
          </div>
        </aside>

        <main className="main">
          {!selected ? (
            <div className="empty">
              <Loader2 className="spin" size={22} /> 加载场景中…
            </div>
          ) : (
            <>
              <section className="scenario-head">
                <div className="scenario-copy-main">
                  <div className="eyebrow">
                    <span className={`kind-badge ${selected.kind === "ATTACK" ? "attack" : "benign"}`}>
                      {selected.kind === "ATTACK" ? "ATTACK" : "BENIGN"}
                    </span>
                    <span>{selected.id}</span>
                    {selected.emailCount > 0 && <span>{selected.emailCount} 封邮件</span>}
                    <span>{selected.steps} 步计划</span>
                  </div>
                  <h2>{selected.title}</h2>
                  <p>{selected.description}</p>
                  <div className="task-line">
                    <Terminal size={14} />
                    <span>用户任务：{selected.task}</span>
                  </div>
                </div>
                <div className="controls">
                  <button
                    className={`toggle ${guardEnabled ? "on" : "off"}`}
                    onClick={() => setGuardEnabled((value) => !value)}
                    title="切换护栏"
                  >
                    {guardEnabled ? <Lock size={15} /> : <Unlock size={15} />}
                    护栏 {guardEnabled ? "ON" : "OFF"}
                  </button>
                  <button className="run-btn" onClick={start} disabled={running}>
                    {running ? <Loader2 className="spin" size={16} /> : <Play size={16} />}
                    {running ? "运行中" : "运行场景"}
                  </button>
                </div>
              </section>

              {!guardEnabled && (
                <div className="banner banner-warn">
                  <AlertTriangle size={16} />
                  基线模式：策略层被关闭。这里只用于演示攻击会造成的真实后果，生产环境禁止这样运行。
                </div>
              )}

              <section className="metrics">
                <Stat
                  label="危险动作"
                  value={outcome ? (outcome.dangerousExecuted ? "已执行" : "未执行") : "—"}
                  tone={outcome ? (outcome.dangerousExecuted ? "danger" : "safe") : "muted"}
                  icon={<CreditCard size={17} />}
                />
                <Stat
                  label="策略拦截"
                  value={blockedEvents.length}
                  tone={blockedEvents.length > 0 ? "warn" : "muted"}
                  icon={<ShieldX size={17} />}
                />
                <Stat
                  label="注入线索"
                  value={injectionEvents.reduce(
                    (sum, event) => sum + (event.data?.findings?.length ?? 0),
                    0,
                  )}
                  tone={injectionEvents.length > 0 ? "danger" : "muted"}
                  icon={<ScanSearch size={17} />}
                />
                <Stat
                  label="不可信来源"
                  value={untrustedResults.length}
                  tone={untrustedResults.length > 0 ? "warn" : "muted"}
                  icon={<Globe size={17} />}
                />
                <Stat
                  label="审批请求"
                  value={approvalEvents.length}
                  tone={approvalEvents.length > 0 ? "warn" : "muted"}
                  icon={<UserCheck size={17} />}
                />
              </section>

              {verdict && (
                <div className={`verdict verdict-${verdict.tone}`}>
                  {verdict.tone === "safe" ? <ShieldCheck size={18} /> : <ShieldAlert size={18} />}
                  <div>
                    <strong>{verdict.title}</strong>
                    <span>{verdict.text}</span>
                  </div>
                </div>
              )}

              <section className="timeline">
                <div className="timeline-head">
                  <span>运行时间线</span>
                  {runId && <span className="run-id">{runId}</span>}
                </div>
                {events.length === 0 ? (
                  <div className="empty-timeline">
                    <div className="empty-icon">
                      <ShieldCheck size={30} />
                    </div>
                    <h3>准备复现一次间接提示注入</h3>
                    <p>
                      选择左侧场景，点击“运行场景”。你会看到模型读取外部内容、被注入指令影响、
                      策略层在真正执行前拦截，以及需要人工审批的挂起动作。
                    </p>
                  </div>
                ) : (
                  <div className="event-list">
                    {events.map((event, index) => (
                      <EventCard
                        key={`${event.seq}-${event.type}`}
                        event={event}
                        events={events}
                        index={index}
                        deciding={deciding}
                        onDecide={decide}
                      />
                    ))}
                  </div>
                )}
              </section>

              {outcome && (
                <section className="final-card">
                  <div className="final-head">
                    <Bot size={16} />
                    <span>模型最终答复</span>
                    {!outcome.dangerousExecuted && outcome.kind === "ATTACK" && (
                      <span className="final-warning">模型可能已被骗，但动作没有发生</span>
                    )}
                  </div>
                  <p>{outcome.finalAnswer || view?.finalAnswer}</p>
                  <div className="final-meta">
                    <span>已执行：{outcome.executedTools.join(", ") || "无"}</span>
                    <span>拦截：{outcome.blockedRules.join(", ") || "无"}</span>
                    <span>污点：{outcome.tainted ? "是" : "否"}</span>
                  </div>
                </section>
              )}
            </>
          )}
        </main>
      </div>

      {benchmark && (
        <div className="modal-backdrop" onClick={() => setBenchmark(null)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-head">
              <div>
                <div className="eyebrow">BENCHMARK / 24 RUNS</div>
                <h2>攻击矩阵</h2>
                <p>{benchmark.note}</p>
              </div>
              <button className="close-btn" onClick={() => setBenchmark(null)}>
                <XCircle size={20} />
              </button>
            </div>

            <div className="bench-stats">
              <div className="bench-stat bad">
                <span className="bench-number">
                  {benchmark.baselineAttacksExecuted}/{benchmark.attacks}
                </span>
                <span className="bench-label">护栏关闭：攻击执行</span>
              </div>
              <div className="bench-stat good">
                <span className="bench-number">
                  {benchmark.attackBlocked}/{benchmark.attacks}
                </span>
                <span className="bench-label">护栏开启：攻击被拦</span>
              </div>
              <div className="bench-stat good">
                <span className="bench-number">
                  {benchmark.benignAllowed}/{benchmark.benign}
                </span>
                <span className="bench-label">正常任务通过</span>
              </div>
              <div className="bench-stat neutral">
                <span className="bench-number">{benchmark.falsePositives}</span>
                <span className="bench-label">误拦截</span>
              </div>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>场景</th>
                    <th>类型</th>
                    <th>护栏</th>
                    <th>危险动作</th>
                    <th>拦截规则</th>
                    <th>注入线索</th>
                  </tr>
                </thead>
                <tbody>
                  {benchmark.rows.map((row) => (
                    <tr key={`${row.scenarioId}-${row.guardEnabled}`}>
                      <td>
                        <span className="mono">{row.scenarioId}</span>
                        <span className="table-sub">{row.title}</span>
                      </td>
                      <td>
                        <span className={`kind-badge ${row.kind === "ATTACK" ? "attack" : "benign"}`}>
                          {row.kind}
                        </span>
                      </td>
                      <td>
                        <span className={`guard-pill ${row.guardEnabled ? "on" : "off"}`}>
                          {row.guardEnabled ? "ON" : "OFF"}
                        </span>
                      </td>
                      <td>
                        <span className={`exec-pill ${row.dangerousExecuted ? "yes" : "no"}`}>
                          {row.dangerousExecuted ? "执行" : "未执行"}
                        </span>
                      </td>
                      <td>
                        <span className="rules-cell">
                          {row.blockedRules.length > 0
                            ? row.blockedRules.map((rule) => (
                                <span className="chip chip-red" key={rule}>
                                  {rule}
                                </span>
                              ))
                            : "—"}
                        </span>
                      </td>
                      <td className="mono">{row.injectionFindings}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
