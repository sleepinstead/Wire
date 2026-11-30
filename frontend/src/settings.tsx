import { useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Check, SunMoon, Trash2, TriangleAlert } from "lucide-react";
import { ruleUnits, rules, scoringRules, type Config, type DemoPace, type EngineSettings, type Preferences, type Rule, type ScoreSetting } from "./preferences";
import "./styles/settings.css";

const sections = {
  appearance: "Appearance",
  monitoring: "Monitoring",
  detection: "Detection",
  scoring: "Risk scoring",
  storage: "Storage",
};

const demoPaceDescriptions: Record<DemoPace, string> = {
  observational: "Simulated activity about every 12–18 seconds.",
  presentation: "Simulated activity about every 5–7 seconds.",
  fast: "Simulated activity about every 2–3 seconds.",
};

const presets = [
  ["Sensitive", { ports: 6, syn: 15, spike: 50 }],
  ["Balanced", { ports: 12, syn: 30, spike: 100 }],
  ["Conservative", { ports: 24, syn: 60, spike: 200 }],
] as const;

type NumericSetting = Rule | ScoreSetting | "retention";
const max: Record<NumericSetting, number> = {
  ports: 50, syn: 100, spike: 250, retention: 365,
  scorePorts: 100, scoreSyn: 100, scoreSpike: 100, scoreEcho: 100, scoreSsh: 100,
};
const minimum = (key: NumericSetting) => key.startsWith("score") ? 0 : key === "retention" ? 1 : 2;

function Choices<T extends string>({ label, value, items, onChange }: {
  label: string; value: T; items: readonly (readonly [T, string])[]; onChange: (value: T) => void;
}) {
  return <div className="segmented settings-choices" role="group" aria-label={label}>
    {items.map(([key, text]) => <button type="button" key={key} aria-pressed={value === key} onClick={() => onChange(key)}>{text}</button>)}
  </div>;
}

function Section({ name, description, controls, children }: {
  name: keyof typeof sections; description: string; controls?: ReactNode; children?: ReactNode;
}) {
  return <section className="settings-section card" id={`settings-${name}`} tabIndex={-1} aria-labelledby={`settings-${name}-title`}>
    <header className="settings-section-head" data-compact={!children}>
      {name === "appearance" && <span className="settings-section-icon"><SunMoon size={17} strokeWidth={1.8} aria-hidden="true" /></span>}
      <div><h2 id={`settings-${name}-title`}>{sections[name]}</h2><p>{description}</p></div>
      {controls && <div className="settings-section-control">{controls}</div>}
    </header>
    {children && <div className="settings-section-body">{children}</div>}
  </section>;
}

function Row({ label, description, children }: { label: string; description: string; children: ReactNode }) {
  return <div className="preference-row">
    <div className="preference-copy"><strong>{label}</strong><p>{description}</p></div>
    <div className="preference-control">{children}</div>
  </div>;
}

function getChanges<T extends object>(draft: Partial<T>, original: T | null): Partial<T> {
  return Object.fromEntries(Object.entries(draft).filter(([key, value]) => !Object.is(original?.[key as keyof T], value))) as Partial<T>;
}

export function SettingsPage({ config, preferences, online, monitoring, save, clearDatabase }: {
  config: Config | null; preferences: Preferences; online: boolean | null; monitoring: boolean;
  save: (engine: Partial<EngineSettings>, browser: Partial<Preferences>) => Promise<void>;
  clearDatabase: () => Promise<number>;
}) {
  const [engineEdits, setEngineEdits] = useState<Partial<EngineSettings>>({});
  const [browserEdits, setBrowserEdits] = useState<Partial<Preferences>>({});
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState("");
  const saveBar = useRef<HTMLElement>(null);
  const confirm = useRef<HTMLDialogElement>(null);
  const clearConfirm = useRef<HTMLDialogElement>(null);
  const [clearing, setClearing] = useState(false);
  const [clearError, setClearError] = useState("");
  const [clearMessage, setClearMessage] = useState("");
  const engine: EngineSettings | null = config ? { ...config, ...engineEdits } : null;
  const browser = { ...preferences, ...browserEdits };
  const engineChanges = getChanges(engineEdits, config);
  const browserChanges = getChanges(browserEdits, preferences);
  const engineDirty = Object.keys(engineChanges).length > 0;
  const dirty = engineDirty || Object.keys(browserChanges).length > 0;
  useLayoutEffect(() => {
    const bar = saveBar.current;
    if (!bar) return;
    const root = document.documentElement;
    const update = () => root.style.setProperty("--settings-save-height", `${bar.offsetHeight}px`);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(bar);
    return () => {
      observer.disconnect();
      root.style.removeProperty("--settings-save-height");
    };
  }, [dirty]);
  const shorten = Boolean(config && engine && engine.retention < config.retention);
  const preset = engine ? presets.find(([, values]) => rules.every(([key]) => values[key] === engine[key]))?.[0] : undefined;
  const invalid = (key: NumericSetting) => !engine || !Number.isInteger(engine[key]) || engine[key] < minimum(key) || engine[key] > max[key];
  const invalidCount = engineDirty && (Object.keys(max) as NumericSetting[]).some(invalid);

  function changeBrowser<T extends keyof Preferences>(key: T, value: Preferences[T]) {
    setFeedback("");
    setBrowserEdits(current => ({ ...current, [key]: value }));
  }

  function changeEngine(edits: Partial<EngineSettings>) {
    setFeedback("");
    setEngineEdits(current => ({ ...current, ...edits }));
  }

  function discard() {
    setEngineEdits({});
    setBrowserEdits({});
    setFeedback("");
  }

  async function apply() {
    if (saving || !dirty || invalidCount || (engineDirty && !online)) return;
    setSaving(true);
    setFeedback("");
    try {
      await save(engineChanges, browserChanges);
      discard();
    } catch (error) {
      setFeedback((error as Error).message);
    } finally {
      setSaving(false);
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (shorten && dirty && !invalidCount && !saving) {
      confirm.current?.showModal();
      return;
    }
    void apply();
  }

  async function clearRecordedData() {
    if (clearing || !online || monitoring) return;
    setClearing(true);
    setClearError("");
    try {
      const deleted = await clearDatabase();
      clearConfirm.current?.close();
      setClearMessage(deleted === 0
        ? "There was no recorded data to clear."
        : `Cleared ${deleted} ${deleted === 1 ? "session" : "sessions"} and associated traffic and alerts.`);
    } catch (error) {
      setClearError((error as Error).message);
    } finally {
      setClearing(false);
    }
  }

  function numeric(key: NumericSetting, name: string, unit: string) {
    if (!engine) return null;
    const bad = Object.hasOwn(engineEdits, key) && invalid(key);
    const min = minimum(key);
    return <div className="settings-numeric">
      <div className="settings-number-wrap" data-invalid={bad}>
        <input type="number" inputMode="numeric" step={1} min={min} max={max[key]}
          aria-label={name} aria-invalid={bad} aria-describedby={bad ? `settings-${key}-error` : undefined}
          value={Number.isNaN(engine[key]) ? "" : engine[key]}
          onChange={event => changeEngine({ [key]: event.target.valueAsNumber })} />
        <span aria-hidden="true">{unit}</span>
      </div>
      {bad && <small id={`settings-${key}-error`} className="settings-error">Enter a whole number from {min} to {max[key]}.</small>}
    </div>;
  }

  const offline = !config || online === false;
  const cannotSave = invalidCount || (engineDirty && !online);
  const pendingMessage = invalidCount ? "Fix the highlighted values." : cannotSave ? "Reconnect the local backend to save." : "Unsaved changes";

  return <div className="settings-page">
    <header className="page-head settings-page-head">
      <div><h1 className="page-title" tabIndex={-1}>Settings</h1><p className="page-sub">Manage your monitoring preferences.</p></div>
      <span className="settings-save-state" data-dirty={dirty} role="status">{dirty ? <i /> : <Check size={14} />}
        {saving ? "Saving…" : dirty ? "Unsaved changes" : "All changes saved"}
      </span>
    </header>
    <form className="settings-content" noValidate onSubmit={submit}>
      <fieldset className="settings-fields" disabled={saving}>
        <Section name="appearance" description="Choose your color theme." controls={
          <Choices label="Color theme" value={browser.theme} items={[["system", "System"], ["light", "Light"], ["dark", "Dark"]]}
            onChange={value => changeBrowser("theme", value)} />
        } />

        <Section name="monitoring" description="Set your defaults for new sessions and alerts.">
          <Row label="Default capture source" description="Preselected when you open Monitor. You can still switch before a session.">
            <Choices label="Default capture source" value={browser.capture}
              items={[["demo", "Demo"], ["live", "Live capture"]]} onChange={value => changeBrowser("capture", value)} />
          </Row>
          <Row label="Default traffic range" description="Choose the chart’s starting time range.">
            <Choices label="Default traffic range" value={browser.range}
              items={[["all", "Entire session"], ["minute", "Last minute"]]} onChange={value => changeBrowser("range", value)} />
          </Row>
          <Row label="Alert popups" description="Filter what appears on screen. All detections still appear in Alerts.">
            <Choices label="Alert popups" value={browser.popups}
              items={[["all", "All"], ["high", "High only"], ["off", "Off"]]} onChange={value => changeBrowser("popups", value)} />
          </Row>
          {engine && <Row label="Demo pace" description={demoPaceDescriptions[engine.demoPace]}>
            <Choices label="Demo pace" value={engine.demoPace}
              items={[["observational", "Relaxed"], ["presentation", "Presentation"], ["fast", "Fast"]]} onChange={value => changeEngine({ demoPace: value })} />
          </Row>}
        </Section>

        <Section name="detection" description="Set what triggers an alert within a rolling 10-second window.">
          {engine ? <>
            <Row label="Sensitivity" description={preset ? "Pick a preset or adjust individual rules below." : "Custom values are in use. Pick a preset to replace all three thresholds."}>
              <div className="segmented settings-choices" role="group" aria-label="Sensitivity preset">
                {presets.map(([name, values]) => <button type="button" key={name} aria-pressed={preset === name} onClick={() => changeEngine(values)}>{name}</button>)}
              </div>
            </Row>
            {rules.map(([key, name, description]) => <Row key={key} label={name} description={description}>{numeric(key, name, ruleUnits[key])}</Row>)}
          </> : <p className="settings-offline">{online === null ? "Loading settings…" : "Connect to the local backend to edit detection rules."}</p>}
        </Section>

        <Section name="scoring" description="Set a baseline from 0 to 100 for each rule. Changes apply to new alerts.">
          {engine ? scoringRules.map(([key, name]) =>
            <Row key={key} label={name} description="Base risk score">{numeric(key, name + " base risk score", "points")}</Row>
          ) : <p className="settings-offline">{online === null ? "Loading settings…" : "Connect to the local backend to edit risk scores."}</p>}
        </Section>

        <Section name="storage" description="Manage recorded data on this Mac.">
          {engine ? <Row label="Session retention" description="Completed sessions older than this limit are removed.">
            <div className="retention-controls">{numeric("retention", "Session retention", "days")}
              <div className="retention-shortcuts" aria-label="Retention presets" role="group">
                {[7, 30, 90].map(days => <button type="button" key={days} aria-pressed={engine.retention === days}
                  onClick={() => changeEngine({ retention: days })}>{days}d</button>)}
              </div>
            </div>
          </Row> : <p className="settings-offline">{online === null ? "Loading settings…" : "Connect to the local backend to edit retention."}</p>}
          <Row label="Recorded data" description={monitoring ? "Stop monitoring to clear recorded data."
            : online === false ? "Reconnect the local backend to clear recorded data."
            : "Delete saved sessions, traffic, and alerts."}>
            <button type="button" className="btn btn-outline btn-sm" disabled={online !== true || monitoring || clearing}
              onClick={() => {
                setClearMessage("");
                setClearError("");
                clearConfirm.current?.showModal();
              }}>
              <Trash2 size={14} aria-hidden="true" /> Clear database
            </button>
          </Row>
          {clearMessage && <p className="settings-offline small" role="status">{clearMessage}</p>}
        </Section>
      </fieldset>
      {offline && engineDirty && <p className="settings-error" role="alert">Your edits are kept here while the backend reconnects.</p>}
      {feedback && <p className="settings-feedback settings-error" role="alert">
        <TriangleAlert size={15} aria-hidden="true" />{feedback}
      </p>}
      {dirty && <footer className="settings-save-bar" ref={saveBar} aria-label="Pending settings changes">
        <span className="settings-save-message" role="status">
          {cannotSave ? <TriangleAlert size={15} aria-hidden="true" /> : <span className="settings-save-dot" aria-hidden="true" />}
          {pendingMessage}
        </span>
        <div className="settings-save-actions">
          <button type="button" className="btn btn-ghost btn-sm" disabled={saving} onClick={discard}>Discard</button>
          <button className="btn btn-primary btn-sm" type="submit" disabled={saving || cannotSave}>{saving ? "Saving…" : "Save changes"}</button>
        </div>
      </footer>}
    </form>
    <dialog className="settings-confirm card" ref={confirm} aria-labelledby="retention-confirm-title"
      aria-describedby="retention-confirm-description">
      <div className="settings-confirm-body"><TriangleAlert size={21} /><h2 id="retention-confirm-title">Shorten session retention?</h2>
        <p id="retention-confirm-description">Saving a limit of {engine?.retention} days removes completed sessions older than that from this Mac, including their traffic and alerts.</p></div>
      <div className="settings-confirm-actions">
        <button type="button" className="btn btn-outline" autoFocus onClick={() => confirm.current?.close()}>Cancel</button>
        <button type="button" className="btn btn-primary" onClick={() => { confirm.current?.close(); void apply(); }}>Save and apply</button>
      </div>
    </dialog>
    <dialog className="settings-confirm card" ref={clearConfirm} aria-labelledby="clear-database-title"
      aria-describedby="clear-database-description" onCancel={event => { if (clearing) event.preventDefault(); }}>
      <div className="settings-confirm-body">
        <Trash2 size={21} aria-hidden="true" />
        <h2 id="clear-database-title">Clear the database?</h2>
        <p id="clear-database-description">This permanently deletes all saved sessions, traffic, and alerts from this Mac.</p>
        {clearError && <p role="alert">{clearError}</p>}
        {monitoring && <p role="status">Stop monitoring before clearing the database.</p>}
      </div>
      <div className="settings-confirm-actions">
        <button type="button" className="btn btn-outline" autoFocus disabled={clearing}
          onClick={() => clearConfirm.current?.close()}>Cancel</button>
        <button type="button" className="btn btn-danger" disabled={clearing || online !== true || monitoring}
          onClick={() => void clearRecordedData()}>{clearing ? "Clearing…" : "Clear database"}</button>
      </div>
    </dialog>
  </div>;
}
