import { StrictMode, useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { createRoot } from "react-dom/client";
import { Link, NavLink, BrowserRouter, Navigate, Route, Routes, useLocation, useSearchParams } from "react-router-dom";
import { Activity, ArrowLeftRight, ArrowUpRight, Bell, Check, ChevronRight, Circle, Copy, Download, FileText, History, Network, Play, Radio, ScanLine, Settings2, TriangleAlert, Volume2, VolumeX, X } from "lucide-react";
import wireLogoDark from "../../branding/Group 2.svg?inline";
import wireLogoLight from "../../branding/Group 1.svg?inline";
import "@fontsource-variable/inter";
import "@fontsource/atkinson-hyperlegible-mono/400.css";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/shell.css";
import "./styles/ui.css";
import "./styles/pages.css";
import "./styles/monitor.css";
import { ToastViewport, useToasts } from "./toasts";
import { legalPages } from "./legal";
import { echoRule, echoThreshold, loadPreferences, ruleUnits, rules, showAlertPopup, sshRule, sshThreshold, writePreferences, type AlertSeverity, type Config, type EngineSettings, type Mode, type Preferences, type Rule, type Span } from "./preferences";
import { SettingsPage } from "./settings";

const nav = [
  ["/monitor", "Monitor", Activity],
  ["/alerts", "Alerts", Bell],
  ["/history", "History", History],
  ["/settings", "Settings", Settings2],
] as const;

type Status = {
  id: number | null; mode: Mode | null; connected: boolean; error: string | null;
  sshLog: "connecting" | "listening" | "unavailable" | "redacted" | null;
};
type Session = { id: number; mode: Mode; started: number; ended: number | null };
type Saved = Session & { packets: number; bytes: number; alerts: number };
type Alert = { id: number; session_id: number; ts: number; title: string; rule: Rule | "echo" | "ssh"; source: string; severity: AlertSeverity; observed: number; threshold: number; metric: string; window: number; mode: Mode; score?: number };
type Packet = { ts: number; source: string; destination: string; protocol: string; port: number | null; bytes: number };
type Summary = {
  session: Session; packets: number; bytes: number; alert_count: number; elapsed: number;
  start: number; end: number; bucket: number;
  protocols: { protocol: string; packets: number }[];
  sources: { source: string; packets: number; bytes: number }[];
  timeline: { ts: number; packets: number; bytes: number }[];
  alerts: Alert[]; recent: Packet[];
};

async function api<T>(path: string, method = "GET", body?: object, signal?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(5000);
  const response = await fetch("/api" + path, {
    method, headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(typeof error?.detail === "string" ? error.detail : "The request could not be completed.");
  }
  return response.json();
}

const numberFormatter = new Intl.NumberFormat();
const num = (n: number) => numberFormatter.format(n);
const fixed = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 1 });
const stamp = (n: number) => new Date(n * 1000).toLocaleString();
const clock = (n: number) => new Date(n * 1000).toLocaleTimeString();
const size = (n: number) => n >= 1048576 ? fixed(n / 1048576) + " MiB" : n >= 1024 ? fixed(n / 1024) + " KiB" : num(n) + " B";
const label = (mode: Mode) => mode === "demo" ? "Simulated" : "Live";

function Head({ title, description, children, className }: { title: string; description?: string; children?: ReactNode; className?: string }) {
  return <header className={className ? `page-head ${className}` : "page-head"}><div><h1 className="page-title" tabIndex={-1}>{title}</h1>{description && <p className="page-sub">{description}</p>}</div>{children}</header>;
}

function Empty({ title, children }: { title: string; children: ReactNode }) {
  return <div className="empty"><h3>{title}</h3><p>{children}</p></div>;
}

function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  return <span className="verdict-badge" data-tone={tone}>{children}</span>;
}

const severities = {
  high: { label: "High", tone: "danger" },
  medium: { label: "Medium", tone: "warn" },
  low: { label: "Low", tone: "info" },
} as const;

const threatDescriptions: Record<Alert["rule"], string> = {
  ports: "Many ports contacted by one source may indicate a scan to find available services. Authorized network tools can cause this too.",
  syn: "Many connection starts may indicate probing or a SYN flood. Check whether the source is expected; this alert doesn’t confirm an outage or successful connection.",
  spike: "A burst of packets may come from automated activity or a normal transfer. Check the source and nearby traffic for context.",
  echo: "Repeated pings can be used to find active devices, but are also common during network checks. Confirm the source is expected.",
  ssh: "Repeated failed SSH logins may be password guessing against remote access. Check the source and authentication logs; this alert doesn’t mean anyone got in.",
};

function SeverityBadge({ severity }: { severity: AlertSeverity }) {
  const { label, tone } = severities[severity];
  return <Badge tone={tone}>{label}</Badge>;
}

const packetColumns = ["Time", "Source", "Destination", "Protocol", "Port", "Bytes"];

function RecentPackets({ packets = [], capturing = false, skeleton = false }: {
  packets?: Packet[]; capturing?: boolean; skeleton?: boolean;
}) {
  const hasPackets = packets.length > 0;
  return <section className="card packet-details" aria-labelledby={skeleton ? undefined : "recent-packets-title"}>
    <header className="packet-head">
      {skeleton ? <span className="skeleton-bar skeleton-title" /> : <h2 id="recent-packets-title">Recent packets</h2>}
      {skeleton ? <span className="skeleton-bar skeleton-packet-count" /> :
        <span className="packet-count">{capturing || hasPackets ? num(packets.length) : "—"}</span>}
    </header>
    <div className="table-wrap" role={hasPackets ? "region" : undefined}
      aria-label={hasPackets ? "Recent packets table" : undefined} tabIndex={hasPackets ? 0 : undefined}>
      <table>
        <thead><tr>{packetColumns.map(column =>
          <th key={column} scope="col">{skeleton ? <span className="skeleton-bar packet-placeholder" /> : column}</th>)}</tr></thead>
        <tbody>{skeleton ? Array.from({ length: 8 }, (_, row) => <tr key={row}>
          {packetColumns.map(column => <td key={column}><span className="skeleton-bar packet-placeholder" /></td>)}
        </tr>) : hasPackets ? packets.map((packet, index) =>
          <tr key={packet.ts + ":" + index}>
            <td>{clock(packet.ts)}</td><td className="mono">{packet.source}</td><td className="mono">{packet.destination}</td>
            <td>{packet.protocol}</td><td className="mono">{packet.port ?? "—"}</td><td>{num(packet.bytes)}</td>
          </tr>) : <tr><td colSpan={packetColumns.length} className="packet-empty muted small">
            {capturing ? "Recent packets will appear as traffic arrives." : "Individual packets are only available while monitoring."}
          </td></tr>}</tbody>
      </table>
    </div>
  </section>;
}

function Stats({ summary, linkAlerts = false }: { summary: Summary | null; linkAlerts?: boolean }) {
  const items = [
    ["Packets", summary ? num(summary.packets) : "—"],
    ["Transferred", summary ? size(summary.bytes) : "—"],
    ["Avg. packets / sec", summary ? fixed(summary.packets / summary.elapsed) : "—"],
    ["Alerts", summary ? num(summary.alert_count) : "—"],
  ];
  return <dl className="stats card monitor-stats">{items.map(([name, value]) =>
    <div className="stat" key={name}>
      <dt>{name}</dt>
      <dd>{name === "Alerts" && linkAlerts && summary ? <Link to={`/alerts?session=${summary.session.id}`} aria-label={`${value} ${summary.alert_count === 1 ? "alert" : "alerts"} for session ${summary.session.id}`}>
        {value} <ArrowUpRight size={14} aria-hidden="true" />
      </Link> : value}</dd>
    </div>)}</dl>;
}

function Chart({ summary, emptyMessage }: { summary: Summary | null; emptyMessage?: ReactNode }) {
  const [metric, setMetric] = useState<"packets" | "bytes">("packets");
  const [selected, setSelected] = useState<number | null>(null);
  const [hover, setHover] = useState<number | null>(null);
  const hasTraffic = Boolean(summary?.timeline.length);
  const bucket = summary?.bucket ?? 1;
  const start = summary?.start ?? 0;
  const end = summary?.end ?? start;
  const totals = new Map(summary?.timeline.map(row => [row.ts, row[metric]]));
  const slots = Math.max(1, Math.floor((end - start) / bucket) + 1);
  const values = Array.from({ length: slots }, (_, i) => {
    const ts = start + i * bucket;
    return { ts, value: totals.get(ts) ?? 0 };
  });
  const max = Math.max(1, ...values.map(point => point.value));
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(1, max / 4)));
  const step = ([1, 2, 5, 10].find(n => n * magnitude >= max / 4) ?? 10) * magnitude;
  const ceiling = Math.ceil(max / step) * step;
  const ticks = Array.from({ length: Math.round(ceiling / step) + 1 }, (_, i) => ceiling - i * step);
  const position = values.findIndex(point => point.ts === (hover ?? selected));
  const chosen = position < 0 ? slots - 1 : position;
  const point = values[chosen];
  const unit = metric === "packets" ? "Packets" : "Data";
  const reading = metric === "packets" ? `${num(point.value)} ${point.value === 1 ? "packet" : "packets"}` : size(point.value);
  const tickLabel = metric === "packets" ? num : (value: number) => value ? size(value) : "0";
  const bucketLabel = bucket === 1 ? "per second" : `per ${bucket} seconds`;
  const times = [...new Set([0, Math.round((slots - 1) / 3), Math.round((slots - 1) * 2 / 3), slots - 1])];
  return <section className="card card-pad chart-panel">
    <div className="card-head chart-head">
      <div><h2>Traffic activity</h2><p className="small muted">{unit} {bucketLabel}</p></div>
      <div className="segmented" role="group" aria-label="Chart metric">
        <button disabled={!hasTraffic} aria-pressed={metric === "packets"} onClick={() => setMetric("packets")}>Packets</button>
        <button disabled={!hasTraffic} aria-pressed={metric === "bytes"} onClick={() => setMetric("bytes")}>Data</button>
      </div>
    </div>
    {hasTraffic ? <>
      <div className="chart-reading"><span className="mono">{clock(point.ts)}</span><strong>{reading}</strong></div>
      <div className="chart-layout">
        <div className="chart-scale mono" aria-hidden="true">{ticks.map(tick => <span key={tick}>{tickLabel(tick)}</span>)}</div>
        <div className="traffic-plot" tabIndex={0} role="slider" aria-label={`Inspect ${unit.toLowerCase()} over time`}
          aria-valuemin={1} aria-valuemax={slots} aria-valuenow={chosen + 1} aria-valuetext={`${clock(point.ts)}: ${reading}`}
          onPointerLeave={() => setHover(null)} onBlur={() => setSelected(null)}
          onKeyDown={event => {
            const next = event.key === "Home" ? 0 : event.key === "End" ? slots - 1 :
              event.key === "ArrowLeft" || event.key === "ArrowDown" ? Math.max(0, chosen - 1) :
              event.key === "ArrowRight" || event.key === "ArrowUp" ? Math.min(slots - 1, chosen + 1) : null;
            if (next === null) return;
            event.preventDefault();
            setHover(null);
            setSelected(values[next].ts);
          }}>
          <div className="chart-grid" aria-hidden="true">{ticks.map(tick => <i key={tick} />)}</div>
          {values.map(({ ts, value }, i) => {
            const previous = values[i - 1]?.value ?? value;
            const percent = (n: number) => `${n / ceiling * 100}%`;
            return <div className="traffic-bin"
              key={ts} aria-hidden="true" onPointerEnter={() => setHover(ts)} onClick={() => setSelected(selected === ts ? null : ts)}>
              <span className="traffic-area" style={{ height: percent(value) }} />
              <span className="traffic-step" style={{ bottom: percent(value) }} />
              {previous !== value && <span className="traffic-rise"
                style={{ bottom: percent(Math.min(previous, value)), height: percent(Math.abs(value - previous)) }} />}
              {i === chosen && position >= 0 && <span className="traffic-cursor">
                <span style={{ bottom: percent(value) }} />
              </span>}
            </div>;
          })}
        </div>
        <div className="chart-times mono" aria-hidden="true">{times.map((i, index) =>
          <span key={i} data-inner={index > 0 && index < times.length - 1}>{clock(values[i].ts)}</span>)}</div>
      </div>
    </> : <>
      <div className="chart-reading" aria-hidden="true"><span className="mono">—</span><strong>—</strong></div>
      <div className="chart-layout chart-idle">
        <div className="chart-scale mono" aria-hidden="true"><span>—</span><span>—</span><span>0</span></div>
        <div className="traffic-plot">
          <div className="chart-grid" aria-hidden="true"><i /><i /><i /></div>
          <p className="chart-idle-message muted">{emptyMessage ?? "Traffic appears here as soon as packets arrive."}</p>
        </div>
        <div className="chart-times mono" aria-hidden="true"><span>—</span><span>—</span></div>
      </div>
    </>}
  </section>;
}

const recordDate = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" });
const recordClock = new Intl.DateTimeFormat(undefined, { timeStyle: "medium" });

function RecordTime({ timestamp }: { timestamp: number }) {
  const date = new Date(timestamp * 1000);
  return <time className="record-time" dateTime={date.toISOString()}>
    <span>{recordDate.format(date)}</span>
    <span className="record-secondary">{recordClock.format(date)}</span>
  </time>;
}

function RecordsTable({ label, variant, columns, children }: {
  label: string; variant: "alerts" | "history"; columns: readonly (readonly [string, string])[]; children: ReactNode;
}) {
  return <div className="card records-panel" role="region" aria-label={label} tabIndex={0}>
    <table className={`records-table records-${variant}`} role="table" aria-label={label}>
      <thead role="rowgroup"><tr role="row">{columns.map(([key, title]) =>
        <th key={key} scope="col" role="columnheader" data-cell={key}>{title}</th>)}</tr></thead>
      <tbody role="rowgroup">{children}</tbody>
    </table>
  </div>;
}

function AlertTable({ alerts, open, filtered = false }: { alerts: Alert[]; open: (a: Alert) => void; filtered?: boolean }) {
  return alerts.length ? <RecordsTable label="Security alerts" variant="alerts"
    columns={[["detection", "Detection"], ["severity", "Severity"], ["score", "Risk score"], ["source", "Source IP"], ["time", "Detected at"], ["session", "Session"]]}>
    {alerts.map(alert => <tr key={alert.id} role="row">
      <th scope="row" role="rowheader" data-cell="detection">
        <button type="button" className="record-primary" onClick={event => {
          event.currentTarget.focus({ preventScroll: true });
          open(alert);
        }}>
          {alert.title} <ChevronRight size={15} aria-hidden="true" />
        </button>
      </th>
      <td role="cell" data-cell="severity">
        <SeverityBadge severity={alert.severity} />
      </td>
      <td role="cell" data-cell="score">
        <span className="record-mobile-label" aria-hidden="true">Risk score</span>
        {alert.score == null ? "—" : <strong aria-label={`${alert.score} out of 100`}>{num(alert.score)}</strong>}
      </td>
      <td role="cell" data-cell="source">
        <span className="record-mobile-label" aria-hidden="true">Source IP</span>
        <span className="mono record-address">{alert.source}</span>
      </td>
      <td role="cell" data-cell="time">
        <span className="record-mobile-label" aria-hidden="true">Detected at</span>
        <RecordTime timestamp={alert.ts} />
      </td>
      <td role="cell" data-cell="session">
        <span className="record-mobile-label" aria-hidden="true">Session</span>
        <Link className="record-link" to={`/monitor?session=${alert.session_id}`} aria-label={`Open session #${alert.session_id}`}>#{alert.session_id}</Link>
        <span className="record-secondary">{label(alert.mode)}</span>
      </td>
    </tr>)}
  </RecordsTable> : <div className="card"><Empty title={filtered ? "No matching alerts" : "No security alerts"}>
    {filtered ? "Choose another severity to see more alerts." : "When a rule fires, the alert will appear here."}
  </Empty></div>;
}

function HistoryTable({ sessions }: { sessions: Saved[] }) {
  return <RecordsTable label="Monitoring sessions" variant="history"
    columns={[["session", "Session"], ["time", "Started"], ["duration", "Duration"], ["packets", "Packets"], ["alerts", "Alerts"], ["report", "Report"]]}>
    {sessions.map(session => <tr key={session.id} role="row">
      <th scope="row" role="rowheader" data-cell="session">
        <Link className="record-primary" to={`/monitor?session=${session.id}`}>Session #{session.id} <ChevronRight size={15} aria-hidden="true" /></Link>
        <span className="record-secondary">{label(session.mode)}</span>
      </th>
      <td role="cell" data-cell="time">
        <span className="record-mobile-label" aria-hidden="true">Started</span>
        <RecordTime timestamp={session.started} />
      </td>
      <td role="cell" data-cell="duration">
        <span className="record-mobile-label" aria-hidden="true">Duration</span>
        {session.ended !== null ? num(Math.max(0, Math.round(session.ended - session.started))) + " s" : "In progress"}
      </td>
      <td role="cell" data-cell="packets"><span className="record-mobile-label" aria-hidden="true">Packets</span>{num(session.packets)}</td>
      <td role="cell" data-cell="alerts">
        <span className="record-mobile-label" aria-hidden="true">Alerts</span>
        {session.alerts ? <Link className="record-link" to={`/alerts?session=${session.id}`}
          aria-label={`${num(session.alerts)} ${session.alerts === 1 ? "alert" : "alerts"} for session #${session.id}`}>{num(session.alerts)}</Link> : <span className="muted">0</span>}
      </td>
      <td role="cell" data-cell="report">
        {session.ended !== null ? <Link className="btn btn-ghost btn-sm record-report" to={`/history?report=${session.id}`}
          aria-label={`Report for session ${session.id}`}><FileText size={15} aria-hidden="true" /> Report</Link> : <span className="muted">—</span>}
      </td>
    </tr>)}
  </RecordsTable>;
}

function AlertDetail({ alert, close }: { alert: Alert; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [copyStatus, setCopyStatus] = useState<"copied" | "failed" | null>(null);
  const rule = detectionRules.find(([key]) => key === alert.rule);
  const Icon = rule ? ruleIcons[rule[0]] : TriangleAlert;
  const severity = severities[alert.severity].label;
  const threatDescription = threatDescriptions[alert.rule];
  useEffect(() => {
    const node = dialog.current;
    if (node && !node.open) node.showModal();
  }, []);
  const dismiss = () => dialog.current?.close();

  async function copySource() {
    try {
      await navigator.clipboard.writeText(alert.source);
      setCopyStatus("copied");
    } catch {
      setCopyStatus("failed");
    }
  }

  return <dialog className="detail-drawer" ref={dialog} aria-labelledby="alert-detail-title" onClose={close}
    onClick={event => {
      if (event.target !== event.currentTarget) return;
      const bounds = event.currentTarget.getBoundingClientRect();
      if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) dismiss();
    }}>
    <header className="drawer-head">
      <span className="drawer-rule-icon" data-severity={alert.severity}><Icon size={20} aria-hidden="true" /></span>
      <div className="drawer-title">
        <h2 id="alert-detail-title">{alert.title}</h2>
        <span className="drawer-severity" data-severity={alert.severity}>{severity} severity</span>
      </div>
      <button autoFocus type="button" className="icon-btn" aria-label="Close alert" onClick={dismiss}><X size={18} aria-hidden="true" /></button>
    </header>
    <div className="drawer-body">
      <div className="drawer-evidence">
        <div className="drawer-evidence-head">
          <div><h3>{alert.metric}</h3>{rule && <p className="muted small">{rule[2]}</p>}</div>
          <span className="drawer-window">{num(alert.window)} s window</span>
        </div>
        <dl className="drawer-counts">
          <div><dt>Risk score</dt><dd>{alert.score == null ? "—" : `${num(alert.score)} / 100`}</dd></div>
          <div><dt>Observed</dt><dd>{num(alert.observed)}</dd></div>
          <div><dt>Threshold</dt><dd>{num(alert.threshold)}</dd></div>
        </dl>
      </div>
      <section className="drawer-threat" data-severity={alert.severity} aria-labelledby="drawer-threat-title">
        <h3 id="drawer-threat-title">What this means</h3>
        <p>{threatDescription}</p>
      </section>
      <dl className="drawer-properties">
        <div>
          <dt>Source IP</dt>
          <dd className="drawer-source">
            <code>{alert.source}</code>
            <button type="button" className="btn btn-ghost btn-sm drawer-copy" onClick={() => void copySource()}>
              {copyStatus === "copied" ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
              {copyStatus === "copied" ? "Copied" : "Copy IP"}
            </button>
          </dd>
        </div>
        <div><dt>Detected at</dt><dd><RecordTime timestamp={alert.ts} /></dd></div>
        <div><dt>Session</dt><dd><strong>#{alert.session_id}</strong> <span className="muted">· {label(alert.mode)}</span></dd></div>
      </dl>
      <p role="status" className={copyStatus === "failed" ? "muted small" : "visually-hidden"}>
        {copyStatus === "copied" ? "Source IP copied." : copyStatus === "failed" ? "Couldn’t copy. Select the address to copy it." : ""}
      </p>
    </div>
    <footer className="drawer-footer">
      <Link className="btn btn-primary" to={"/monitor?session=" + alert.session_id + "#traffic"} onClick={dismiss}>
        View session traffic <ArrowUpRight size={15} aria-hidden="true" />
      </Link>
    </footer>
  </dialog>;
}

function TrafficSkeleton() {
  return <>
    <p className="visually-hidden" role="status">Start monitoring to see traffic.</p>
    <div className="traffic-skeleton" aria-hidden="true">
      <div className="stats card monitor-stats">
        {[68, 86, 110, 48].map(width => <div className="stat" key={width}>
          <span className="skeleton-bar" style={{ width }} />
          <span className="skeleton-bar skeleton-value" />
        </div>)}
      </div>
      <div className="card card-pad chart-panel">
        <div className="card-head chart-head">
          <div>
            <span className="skeleton-bar skeleton-title" />
            <span className="skeleton-bar skeleton-subtitle" />
          </div>
          <span className="skeleton-bar skeleton-control" />
        </div>
        <div className="chart-reading"><span className="skeleton-bar skeleton-reading" /></div>
        <div className="chart-layout">
          <div className="chart-scale">
            {[0, 1, 2, 3].map(tick => <span className="skeleton-bar skeleton-tick" key={tick} />)}
          </div>
          <div className="traffic-plot"><div className="chart-grid"><i /><i /><i /><i /></div></div>
          <div className="chart-times">
            {[0, 1, 2, 3].map(tick => <span className="skeleton-bar skeleton-time" data-inner={tick === 1 || tick === 2} key={tick} />)}
          </div>
        </div>
      </div>
      <div className="overview breakdown breakdown-compact">
        <div className="card card-pad">
          <span className="skeleton-bar skeleton-title" />
          {[0, 1, 2].map(row => <div className="protocol-row skeleton-row" key={row}>
            <div className="protocol-label"><span className="skeleton-bar" /><span className="skeleton-bar" /></div>
            <div className="protocol-meter" />
          </div>)}
        </div>
        <div className="card card-pad">
          <span className="skeleton-bar skeleton-title" />
          {[0, 1, 2, 3, 4].map(row => <div className="skeleton-source-row" key={row}>
            <span className="skeleton-bar" /><span className="skeleton-bar" /><span className="skeleton-bar" />
          </div>)}
        </div>
      </div>
      <RecentPackets skeleton />
    </div>
  </>;
}

function CaptureCommand() {
  const command = "bash scripts/capture.sh";
  const [feedback, setFeedback] = useState<"copied" | "failed" | null>(null);
  useEffect(() => {
    if (feedback !== "copied") return;
    const timer = window.setTimeout(() => setFeedback(null), 2000);
    return () => window.clearTimeout(timer);
  }, [feedback]);

  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(command);
      setFeedback("copied");
    } catch {
      setFeedback("failed");
    }
  }

  return <>
    <div className="capture-command">
      <code>{command}</code>
      <button type="button" className="icon-btn icon-btn-sm" aria-label="Copy capture command"
        title={feedback === "copied" ? "Copied" : "Copy command"} onClick={copyCommand}>
        {feedback === "copied" ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
      </button>
    </div>
    <p role="status" className={feedback === "failed" ? "muted small" : "visually-hidden"}>
      {feedback === "copied" ? "Command copied." : feedback === "failed" ? "Couldn’t copy the command. Select it to copy manually." : ""}
    </p>
  </>;
}

function MonitorPage({ status, act, busy, defaults }: {
  status: Status; act: (path: string, data?: object) => void;
  busy: boolean; defaults: Pick<Preferences, "capture" | "range">;
}) {
  const [mode, setMode] = useState<Mode>(defaults.capture);
  const [span, setSpan] = useState<Span>(defaults.range);
  const [query] = useSearchParams();
  const requested = sessionNumber(query.get("session"));
  const sessionId = requested ?? status.id;
  const { summary, error } = useSummary(sessionId, span, sessionId !== null && sessionId === status.id);
  const selection = status.mode ?? mode;
  const recording = status.id !== null && status.connected && !status.error;
  const inspecting = requested !== null;
  const chartEmptyMessage = summary
    ? !inspecting && status.mode === "live" && recording
      ? "Waiting for IP packets on the selected interface."
      : undefined
    : !error ? <span role="status">Loading session traffic…</span> : undefined;
  const description = inspecting
    ? `Session #${requested}${summary ? ` · ${label(summary.session.mode)} · ${stamp(summary.session.started)}` : ""}`
    : "Capture local traffic or watch a simulated session.";
  return <>
    <Head title="Monitor" description={description} className="monitor-head">
      {inspecting && <Link className="btn btn-outline" to="/monitor">Back to monitor</Link>}
    </Head>
    {!inspecting && <section className="card capture-panel" aria-labelledby="capture-title">
      <div className="capture-toolbar">
        <div className="capture-copy">
          <h2 id="capture-title">{status.id ? (selection === "demo" ? "Demo session" : "Live session") : "New session"}</h2>
          <p className="muted small">{selection === "demo" ? "Simulated traffic and alerts. Works offline." : "Real IP packets from this computer’s network interface."}</p>
        </div>
        <div className="capture-actions" data-idle={status.id === null}>
          {!status.id && <button type="button" className="btn btn-outline capture-mode-button" disabled={busy}
            aria-label={selection === "demo" ? "Demo mode. Switch to live capture" : "Live capture mode. Switch to demo"}
            onClick={() => setMode(current => current === "demo" ? "live" : "demo")}>
            <span>{selection === "demo" ? "Demo" : "Live capture"}</span> <ArrowLeftRight size={14} aria-hidden="true" />
          </button>}
          {status.id && <span className={recording ? "visually-hidden" : "capture-status"} role="status">
            {!recording && <Circle size={7} aria-hidden="true" />}
            {recording ? "Recording" : status.error ? "Capture interrupted" : "Waiting for capture"}
          </span>}
          <button className={`btn capture-monitor-button ${status.id ? "btn-stop-monitoring" : "btn-start-monitoring"}`} disabled={busy}
            onClick={() => status.id ? act("/stop") : act("/start", { mode })}>
            {status.id ? <Circle className="recording-dot" data-recording={recording} size={13} fill="currentColor" aria-hidden="true" /> :
              <Play size={15} aria-hidden="true" />}
            <span>{status.id ? "Stop monitoring" : "Start monitoring"}</span>
          </button>
        </div>
      </div>
      {status.id && status.mode === "live" && <div className="capture-setup">
        <details open={!status.connected}>
          <summary><Radio size={14} aria-hidden="true" /> Connect live capture</summary>
          <p className="muted small">Run this in Terminal from the project directory. To choose an interface, add its name after the command.</p>
          <CaptureCommand />
        </details>
      </div>}
      {status.error && <p className="capture-error small" role="alert">{status.error}</p>}
      {status.sshLog === "unavailable" && <p className="capture-error small" role="status">
        SSH detection is unavailable. Wire needs read access to this computer’s SSH authentication logs.
      </p>}
      {status.sshLog === "redacted" && <p className="capture-error small" role="status">
        Some SSH failures have hidden source addresses. Wire can only count failures with visible addresses.
      </p>}
    </section>}
    <section className="traffic-section" id="traffic" tabIndex={-1} aria-labelledby="traffic-title">
      <div className="section-heading">
        <div className="traffic-heading"><h2 id="traffic-title">Traffic</h2>
          {sessionId !== null && <span className="faint small">Session #{sessionId}</span>}
        </div>
        {sessionId === null ? <span className="skeleton-bar skeleton-range" aria-hidden="true" /> :
          <div className="segmented" role="group" aria-label="Time range">
            <button aria-pressed={span === "all"} onClick={() => setSpan("all")}>Entire session</button>
            <button aria-pressed={span === "minute"} onClick={() => setSpan("minute")}>Last minute</button>
          </div>}
      </div>
      {sessionId === null ? <TrafficSkeleton /> : <>
        {error && <p className="callout" role="alert">{error}</p>}
        <Stats summary={summary} linkAlerts />
        <Chart key={sessionId} summary={summary} emptyMessage={chartEmptyMessage} />
        <TrafficDetails summary={summary} scrollSources capturing={sessionId === status.id} />
      </>}
    </section>
  </>;
}

function sessionNumber(value: string | null) {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

function useSummary(id: number | null, span: Span, live: boolean) {
  const [result, setResult] = useState<{ id: number; span: Span; summary: Summary | null; error: string } | null>(null);
  useEffect(() => {
    if (id === null) return;
    const controller = new AbortController();
    let timer = 0;
    async function refresh(sessionId: number) {
      try {
        const summary = await api<Summary>(`/sessions/${sessionId}?span=${span}`, "GET", undefined, controller.signal);
        if (!controller.signal.aborted) setResult({ id: sessionId, span, summary, error: "" });
      } catch (error) {
        if (!controller.signal.aborted) setResult(previous => ({
          id: sessionId, span,
          summary: previous?.id === sessionId && previous.span === span ? previous.summary : null,
          error: (error as Error).message,
        }));
      } finally {
        if (live && !controller.signal.aborted) timer = window.setTimeout(() => void refresh(sessionId), 1000);
      }
    }
    void refresh(id);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [id, span, live]);
  return result?.id === id && result.span === span ? result : { summary: null, error: "" };
}

function TrafficDetails({ summary, scrollSources = false, capturing = false }: {
  summary: Summary | null; scrollSources?: boolean; capturing?: boolean;
}) {
  const packets = summary?.recent ?? [];
  const scrollable = scrollSources && (summary?.sources.length ?? 0) > 4;
  const scrollableProtocols = scrollSources && (summary?.protocols.length ?? 0) > 3;
  return <>
    <div className={scrollSources ? "overview breakdown breakdown-compact" : "overview breakdown"}>
      <section className="card card-pad"><h2>Protocols</h2>
        {summary?.protocols.length ? <ul className="protocol-list" tabIndex={scrollableProtocols ? 0 : undefined}>{summary.protocols.map(protocol => {
          const share = summary.packets ? protocol.packets / summary.packets : 0;
          const percent = share.toLocaleString(undefined, { style: "percent", maximumFractionDigits: 1 });
          return <li key={protocol.protocol} className="protocol-row">
            <div className="protocol-label"><span className="mono">{protocol.protocol}</span><span className="muted small">{num(protocol.packets)} · {percent}</span></div>
            <div className="protocol-meter" aria-hidden="true"><i style={{ width: `${share * 100}%` }} /></div>
          </li>;
        })}</ul> : <Empty title="No protocols yet">Protocols appear as packets arrive.</Empty>}
      </section>
      <section className="card card-pad"><h2>Top sources</h2>
        {summary?.sources.length ? <div className={scrollSources ? "sources-scroll" : undefined}
          role={scrollable ? "region" : undefined} aria-label={scrollable ? "Scrollable top sources" : undefined}
          tabIndex={scrollable ? 0 : undefined}>
          <table className="traffic-sources">
            <thead><tr><th scope="col">Source IP</th><th scope="col">Packets</th><th scope="col">Data</th></tr></thead>
            <tbody>{summary.sources.map(source => <tr key={source.source}>
              <th scope="row" className="mono">{source.source}</th><td>{num(source.packets)}</td><td>{size(source.bytes)}</td>
            </tr>)}</tbody>
          </table>
        </div> : <Empty title="No sources yet">Source addresses appear as packets arrive.</Empty>}
      </section>
    </div>
    {(scrollSources || packets.length > 0) && <RecentPackets packets={packets} capturing={capturing} />}
  </>;
}

const detectionRules = [...rules, echoRule, sshRule] as const;
const ruleIcons = { ports: ScanLine, syn: Network, spike: Activity, echo: Radio, ssh: TriangleAlert };

function Rules({ config }: { config: Config | null }) {
  return <section className="card rules-panel" aria-labelledby="rules-title">
    <header className="rules-head">
      <div>
        <h2 id="rules-title">Detection rules</h2>
        <p className="muted small">Traffic rules use a 10-second window. SSH detection checks 60 seconds of authentication logs.</p>
      </div>
      <Link className="btn btn-outline btn-sm" to="/settings#settings-detection">
        Edit thresholds <ArrowUpRight size={14} aria-hidden="true" />
      </Link>
    </header>
    <ul className="rule-list" role="list">
      {detectionRules.map(([key, name, description, severity]) => {
        const Icon = ruleIcons[key];
        const threshold = key === "ssh" ? sshThreshold : key === "echo" ? echoThreshold : config?.[key];
        const unit = key === "ssh" ? "failed logins" : key === "echo" ? "echo requests" : ruleUnits[key];
        return <li className="rule-row" key={key}>
          <div className="rule-identity">
            <span className="rule-icon"><Icon size={17} strokeWidth={1.8} aria-hidden="true" /></span>
            <div>
              <h3>{name}</h3>
              <p className="muted small">{description}</p>
            </div>
          </div>
          <dl className="rule-meta">
            <div>
              <dt>Threshold</dt>
              <dd className="rule-threshold">{threshold !== undefined
                ? <><strong>{num(threshold)}</strong> <span>{unit}</span></>
                : <span>Unavailable</span>}</dd>
            </div>
            <div>
              <dt>Severity</dt>
              <dd><SeverityBadge severity={severity} /></dd>
            </div>
          </dl>
        </li>;
      })}
    </ul>
  </section>;
}

function AlertsPage({ alerts, config, activeId, open }: {
  alerts: Alert[]; config: Config | null; activeId: number | null; open: (alert: Alert) => void;
}) {
  const [filter, setFilter] = useState("all");
  const [query] = useSearchParams();
  const session = sessionNumber(query.get("session"));
  const showRules = query.get("view") === "rules";
  const { summary, error } = useSummary(showRules ? null : session, "all", session !== null && session === activeId);
  const eventsPath = session ? `/alerts?session=${session}` : "/alerts";
  const events = session ? summary?.alerts ?? [] : alerts;
  const visibleAlerts = events.filter(alert => filter === "all" || alert.severity === filter);
  return <>
    <Head title="Alerts" description="Review detections and see what triggers them." />
    <div className="toolbar alerts-toolbar">
      <nav className="section-tabs" aria-label="Alerts views">
        <Link aria-current={!showRules ? "page" : undefined} to={eventsPath}>Events</Link>
        <Link aria-current={showRules ? "page" : undefined} to={session ? `${eventsPath}&view=rules` : "/alerts?view=rules"}>Rules</Link>
      </nav>
      <div className="alerts-toolbar-end" inert={showRules}>
        {session ? <div className="actions align-center"><Badge>Session #{session}</Badge><Link className="btn btn-ghost btn-sm" to="/alerts">Clear session</Link></div> :
          <span className="muted small">{num(visibleAlerts.length)} {visibleAlerts.length === 1 ? "alert" : "alerts"}{events.length === 200 && filter === "all" ? " shown" : ""}</span>}
        <div className="segmented" role="group" aria-label="Severity">{(["all", "high", "medium", "low"] as const).map(severity =>
          <button key={severity} aria-pressed={filter === severity} onClick={() => setFilter(severity)}>
            {severity === "all" ? "All severities" : severities[severity].label}
          </button>)}</div>
      </div>
    </div>
    {showRules ? <Rules config={config} /> :
      error ? <p className="callout" role="alert">{error}</p> : session && !summary ? <p role="status" className="muted">Loading session alerts…</p> :
        <AlertTable alerts={visibleAlerts} open={open} filtered={filter !== "all" && events.length > 0} />}
  </>;
}

function HistoryPage({ sessions, open }: { sessions: Saved[]; open: (a: Alert) => void }) {
  const [filter, setFilter] = useState<"all" | Mode>("all");
  const [query] = useSearchParams();
  const report = sessionNumber(query.get("report"));
  const reportPicker = query.get("report") === "latest";
  const completed = sessions.filter(session => session.ended !== null);
  const rows = sessions.filter(session => filter === "all" || session.mode === filter);
  const reportId = report ?? (reportPicker ? completed[0]?.id : null) ?? null;
  if (reportId !== null) return <>
    <Head title="History" description={`Report for session #${reportId}`}>
      <Link className="btn btn-outline" to="/history">All sessions</Link>
    </Head>
    <SessionReport key={reportId} id={reportId} open={open} />
  </>;
  return <>
    <Head title="History" description="Review past sessions and export their reports." />
    <div className="toolbar">
      <div className="segmented" role="group" aria-label="Session source">{(["all", "demo", "live"] as const).map(mode =>
        <button key={mode} aria-pressed={filter === mode} onClick={() => setFilter(mode)}>
          {mode === "all" ? "All sessions" : mode === "demo" ? "Simulated" : "Live"}
        </button>)}</div>
      <span className="faint small">{num(rows.length)} {rows.length === 1 ? "session" : "sessions"}</span>
    </div>
    {rows.length ? <HistoryTable sessions={rows} /> : <div className="card"><Empty title="No matching sessions">
        {sessions.length ? "Select another source to see more sessions." : "Start monitoring to create your first session."}
      </Empty></div>}
  </>;
}

function SessionReport({ id, open }: { id: number; open: (alert: Alert) => void }) {
  const { summary, error } = useSummary(id, "all", false);
  if (error) return <p className="callout" role="alert">{error}</p>;
  if (!summary) return <p className="muted" role="status">Loading report…</p>;
  const { session } = summary;
  if (session.ended === null) {
    return <div className="card"><Empty title="Session in progress">Stop monitoring to make its report available.</Empty></div>;
  }
  return <article className="report-document">
    <div className="section-heading report-heading"><div><h2>Session #{id}</h2>
      <p className="muted">{label(session.mode)} · {stamp(session.started)} – {stamp(session.ended)}</p></div>
      <div className="actions print-hide"><a className="btn btn-outline btn-sm" href={`/api/sessions/${id}/export`}><Download size={15} /> CSV</a>
        <button className="btn btn-primary btn-sm" onClick={() => window.print()}>Print / Save PDF</button></div></div>
    <Stats summary={summary} /><Chart summary={summary} />
    <TrafficDetails summary={summary} />
    <div className="section-heading"><h2>Alerts</h2>{summary.alert_count > summary.alerts.length && <span className="small muted">Latest {summary.alerts.length} shown. CSV includes all alerts.</span>}</div>
    <AlertTable alerts={summary.alerts} open={open} />
  </article>;
}

const initial: Status = { id: null, mode: null, connected: false, error: null, sshLog: null };
const monitorScrollKey = "wire-monitor-scroll";

function RouteHeadingFocus({ root, lastPath }: { root: RefObject<HTMLDivElement | null>; lastPath: RefObject<string> }) {
  const { pathname, hash } = useLocation();
  useLayoutEffect(() => {
    if (lastPath.current === pathname) return;
    lastPath.current = pathname;
    if (!hash) root.current?.querySelector("h1")?.focus({ preventScroll: true });
  }, [pathname, hash, lastPath, root]);
  return null;
}

function App() {
  const [status, setStatus] = useState(initial);
  const [sessions, setSessions] = useState<Saved[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [config, setConfig] = useState<Config | null>(null);
  const [online, setOnline] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [soundBusy, setSoundBusy] = useState(false);
  const [soundTipDismissed, setSoundTipDismissed] = useState(false);
  const { notices, notify, dismiss, filterAlertNotices } = useToasts();
  const [detail, setDetail] = useState<Alert | null>(null);
  const [preferences, setPreferences] = useState(loadPreferences);
  const [systemDark, setSystemDark] = useState(() => matchMedia("(prefers-color-scheme: dark)").matches);
  const prefsRef = useRef(preferences);
  const dark = preferences.theme === "dark" || (preferences.theme === "system" && systemDark);
  const cursor = useRef<number | null>(null);
  const audio = useRef<AudioContext | null>(null);
  const configRef = useRef<Config | null>(null);
  const settingsVersion = useRef(0);
  const historyVersion = useRef(0);
  const statusVersion = useRef(0);
  const nextCollectionsPoll = useRef(0);
  const soundOverride = useRef<boolean | null>(null);
  const location = useLocation();
  const page = nav.find(([path]) => path === location.pathname)?.[1] ??
    legalPages.find(({ path }) => path === location.pathname)?.title ?? "Monitor";
  const pageContent = useRef<HTMLDivElement>(null);
  const initialLocation = useRef(location);
  const lastFocusedPath = useRef(location.pathname);
  const animatedPage = useRef(page);

  function unlock() {
    try {
      audio.current ??= new AudioContext();
      if (audio.current.state === "suspended") void audio.current.resume().catch(() => {});
    } catch { /* Audio may be blocked by the browser. */ }
  }

  function chime() {
    const context = audio.current;
    if (!context || context.state !== "running") return;
    const start = context.currentTime;
    const playNote = (frequency: number, offset: number) => {
      const tone = context.createOscillator();
      const gain = context.createGain();
      const noteStart = start + offset;
      const duration = 0.24;
      tone.type = "sine";
      tone.frequency.value = frequency;
      gain.gain.setValueAtTime(0.001, noteStart);
      gain.gain.exponentialRampToValueAtTime(0.035, noteStart + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.001, noteStart + duration);
      tone.connect(gain);
      gain.connect(context.destination);
      tone.onended = () => { tone.disconnect(); gain.disconnect(); };
      tone.start(noteStart);
      tone.stop(noteStart + duration + 0.01);
    };
    playNote(659.25, 0);
    playNote(880, 0.11);
  }

  useEffect(() => {
    const controller = new AbortController();
    const get = <T,>(path: string) => api<T>(path, "GET", undefined, controller.signal);
    let timer = 0;
    async function poll() {
      const versionAtStart = settingsVersion.current;
      const historyAtStart = historyVersion.current;
      const statusAtStart = statusVersion.current;
      const refreshCollections = performance.now() >= nextCollectionsPoll.current;
      try {
        const [s, latest, saved, options] = await Promise.all([
          get<Status>("/status"),
          get<Alert[]>(cursor.current === null ? "/alerts" : "/alerts?after=" + cursor.current),
          refreshCollections ? get<Saved[]>("/sessions") : null,
          refreshCollections ? get<Config>("/settings") : null,
        ]);
        if (controller.signal.aborted || historyAtStart !== historyVersion.current) return;
        if (saved && statusAtStart === statusVersion.current && saved.length < 500) {
          const sessionIds = new Set(saved.map(item => item.id));
          setAlerts(current => current.some(a => !sessionIds.has(a.session_id))
            ? current.filter(a => sessionIds.has(a.session_id)) : current);
        }
        const first = cursor.current === null;
        if (first) setAlerts(latest);
        else if (latest.length) {
          setAlerts(current => [...latest.slice().reverse(), ...current].slice(0, 200));
          const filter = prefsRef.current.popups;
          const visible = latest.filter(alert => showAlertPopup(filter, alert.severity));
          notify(visible.map(alert => ({
            type: alert.severity,
            score: alert.score,
            title: alert.title,
            description: `${alert.source} · ${label(alert.mode)}`,
            action: { label: "View alert", run: () => setDetail(alert) },
          })));
          const savedSound = options && versionAtStart === settingsVersion.current ? options.sound : configRef.current?.sound;
          if (soundOverride.current ?? savedSound) chime();
        }
        if (first || latest.length) cursor.current = Math.max(cursor.current ?? 0, ...latest.map(a => a.id));
        if (statusAtStart === statusVersion.current) {
          setStatus(current => current.id === s.id && current.mode === s.mode && current.connected === s.connected &&
            current.error === s.error && current.sshLog === s.sshLog ? current : s);
          if (saved) {
            setSessions(saved);
            nextCollectionsPoll.current = performance.now() + 5000;
          }
        }
        setOnline(true);
        if (options && versionAtStart === settingsVersion.current && JSON.stringify(configRef.current) !== JSON.stringify(options)) {
          configRef.current = options; setConfig(options);
        }
      } catch {
        if (!controller.signal.aborted && historyAtStart === historyVersion.current) {
          setOnline(false);
          nextCollectionsPoll.current = 0;
        }
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(poll, 1000);
      }
    }
    void poll();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [notify]);
  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: dark)");
    const update = (event: MediaQueryListEvent) => setSystemDark(event.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  useEffect(() => { document.documentElement.dataset.theme = dark ? "dark" : "light"; }, [dark]);
  useEffect(() => {
    function dismissSoundTip(event: KeyboardEvent) {
      if (event.key === "Escape") setSoundTipDismissed(true);
    }
    document.addEventListener("keydown", dismissSoundTip);
    return () => document.removeEventListener("keydown", dismissSoundTip);
  }, []);


  function updatePreferences(changes: Partial<Preferences>) {
    const next = { ...prefsRef.current, ...changes };
    const persisted = writePreferences(next);
    prefsRef.current = next;
    setPreferences(next);
    if (changes.popups) filterAlertNotices(changes.popups);
    return persisted;
  }
  useEffect(() => {
    if (page === "History" || page === "Settings") nextCollectionsPoll.current = 0;
  }, [page]);
  useEffect(() => {
    function rememberMonitorScroll() {
      if (window.location.pathname !== "/monitor") return;
      try {
        const position = { search: window.location.search, top: window.scrollY };
        sessionStorage.setItem(monitorScrollKey, JSON.stringify(position));
      } catch { /* Scroll restoration is optional when storage is unavailable. */ }
    }
    window.addEventListener("pagehide", rememberMonitorScroll);
    return () => window.removeEventListener("pagehide", rememberMonitorScroll);
  }, []);
  useLayoutEffect(() => {
    const target = document.getElementById(location.hash.slice(1));
    if (target) {
      target.scrollIntoView();
      target.focus({ preventScroll: true });
    } else if (location !== initialLocation.current) {
      window.scrollTo(0, 0);
    } else if (location.pathname === "/monitor") {
      const navigation = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
      if (navigation?.type !== "reload") return;
      try {
        const position = JSON.parse(sessionStorage.getItem(monitorScrollKey) ?? "null");
        if (position?.search === location.search && typeof position.top === "number") {
          window.scrollTo(0, position.top);
        }
      } catch { /* Leave the browser’s scroll position in place. */ }
    }
  }, [location]);
  useLayoutEffect(() => {
    const changingPage = animatedPage.current !== page;
    animatedPage.current = page;
    const content = pageContent.current;
    const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
    if (reducedMotion.matches || !content?.animate) return;

    const frames = changingPage
      ? [{ opacity: 0.65, translate: "0 5px" }, { opacity: 1, translate: "0 0" }]
      : [{ opacity: 0.8 }, { opacity: 1 }];
    const animation = content.animate(frames, { duration: 220, easing: "cubic-bezier(0.22, 1, 0.36, 1)" });
    const stopForReducedMotion = (event: MediaQueryListEvent) => {
      if (event.matches) animation.cancel();
    };
    reducedMotion.addEventListener("change", stopForReducedMotion);
    return () => {
      animation.cancel();
      reducedMotion.removeEventListener("change", stopForReducedMotion);
    };
  }, [page]);
  async function act(path: string, body?: object) {
    unlock(); setBusy(true);
    try {
      const updated = await api<Status>(path, "POST", body);
      statusVersion.current++;
      nextCollectionsPoll.current = 0;
      setStatus(updated);
    } catch (error) {
      notify([{
        type: "error",
        title: path === "/start" ? "Couldn’t start monitoring" : "Couldn’t stop monitoring",
        description: (error as Error).message,
      }]);
    } finally { setBusy(false); }
  }

  async function saveSettings(engine: Partial<EngineSettings>, browser: Partial<Preferences>) {
    if (Object.keys(engine).length) {
      const updated = await api<Config>("/settings", "PUT", engine);
      settingsVersion.current++;
      configRef.current = updated;
      setConfig(updated);
    }
    const persisted = !Object.keys(browser).length || updatePreferences(browser);
    notify([{ type: "success", title: persisted ? "Settings saved" : "Browser preferences updated for this tab" }]);
  }

  async function clearDatabase() {
    const { deletedSessions } = await api<{ deletedSessions: number }>("/sessions", "DELETE");
    historyVersion.current++;
    nextCollectionsPoll.current = 0;
    setSessions([]);
    setAlerts([]);
    filterAlertNotices("off");
    setDetail(null);
    return deletedSessions;
  }

  async function toggleSound() {
    if (!configRef.current || soundOverride.current !== null) return;
    const sound = !configRef.current.sound;
    if (sound) unlock();
    soundOverride.current = sound;
    setSoundBusy(true);
    try {
      const updated = await api<Config>("/settings/sound", "PATCH", { sound });
      settingsVersion.current++;
      configRef.current = updated;
      setConfig(updated);
    } catch (error) {
      notify([{ type: "error", title: "Couldn’t update alert sound", description: (error as Error).message }]);
    } finally {
      soundOverride.current = null;
      setSoundBusy(false);
    }
  }

  const muted = (soundOverride.current ?? config?.sound) === false;

  return <>
    <a className="skip-link" href="#main">Skip to content</a>
    <div className="app-screen">
      <header className="app-topbar">
        <div className="app-topbar-row">
          <img className="app-logo" src={dark ? wireLogoDark : wireLogoLight} alt="Wire" width={40} height={40} />
          <nav className="app-nav" aria-label="Main navigation">
            {nav.map(([path, name, Icon]) =>
              <NavLink to={path} key={path} title={name}><Icon size={16} aria-hidden="true" /><span>{name}</span></NavLink>)}
          </nav>
          <div className="app-topbar-tools">
            <div className="header-audio" data-tip-dismissed={soundTipDismissed}
              onPointerEnter={event => { if (event.pointerType !== "touch") setSoundTipDismissed(false); }}>
              <button type="button" className="icon-btn header-sound" onClick={() => void toggleSound()}
                onFocus={event => { if (event.currentTarget.matches(":focus-visible")) setSoundTipDismissed(false); }}
                onPointerDown={event => { if (event.pointerType === "touch") setSoundTipDismissed(true); }}
                aria-label="Mute alert sound" aria-pressed={muted} aria-busy={soundBusy}
                disabled={soundBusy || !config || online !== true}>
                {muted ? <VolumeX size={17} strokeWidth={1.8} aria-hidden="true" /> : <Volume2 size={17} strokeWidth={1.8} aria-hidden="true" />}
              </button>
              <span className="header-audio-tip" aria-hidden="true">{muted ? "Unmute alerts" : "Mute alerts"}</span>
            </div>
          </div>
        </div>
      </header>
      <main className="main" id="main" tabIndex={-1}>
        {online === false && <p className="workspace-disconnected" role="status">
          <TriangleAlert size={14} aria-hidden="true" /> Local server disconnected
        </p>}
        <div className="page-content" ref={pageContent}>
          <RouteHeadingFocus root={pageContent} lastPath={lastFocusedPath} />
          <Routes>
            <Route path="/monitor" element={<MonitorPage status={status} act={act} busy={busy || online !== true} defaults={preferences} />} />
            <Route path="/alerts" element={<AlertsPage alerts={alerts} config={config} activeId={status.id} open={setDetail} />} />
            <Route path="/history" element={<HistoryPage sessions={sessions} open={setDetail} />} />
            <Route path="/settings" element={<SettingsPage config={config} preferences={preferences} online={online}
              monitoring={status.id !== null || busy} save={saveSettings} clearDatabase={clearDatabase} />} />
            {legalPages.map(({ path, title, description, sections }) =>
              <Route path={path} key={path} element={<>
                <Head title={title} description={description} />
                <article className="legal-copy">
                  {sections.map(([heading, copy]) =>
                    <section key={heading}><h2>{heading}</h2><p>{copy}</p></section>)}
                </article>
              </>} />)}
            <Route path="/analysis" element={<Navigate to={`/monitor${location.search}#traffic`} replace />} />
            <Route path="/detection" element={<Navigate to="/alerts?view=rules" replace />} />
            <Route path="/report" element={<Navigate to={`/history?report=${sessionNumber(new URLSearchParams(location.search).get("session")) ?? "latest"}`} replace />} />
            <Route path="*" element={<Navigate to="/monitor" replace />} />
          </Routes>
        </div>
      </main>
    </div>
    <footer className="app-footer">
      <div className="app-footer-inner">
        <Link className="app-footer-mark" to="/monitor" aria-label="Go to Monitor">
          <img src={dark ? wireLogoDark : wireLogoLight} alt="" width={28} height={28} />
        </Link>
        <nav className="app-footer-nav" aria-label="Legal">
          {legalPages.map(({ path, label }) => <NavLink key={path} to={path}>{label}</NavLink>)}
        </nav>
        <small className="app-footer-copyright">© 2026 Wire</small>
      </div>
    </footer>
    <ToastViewport notices={notices} dismiss={dismiss} />
    {detail && <AlertDetail alert={detail} close={() => setDetail(null)} />}
  </>;
}

createRoot(document.getElementById("root")!).render(<StrictMode><BrowserRouter><App /></BrowserRouter></StrictMode>);
