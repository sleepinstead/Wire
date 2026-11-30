import { useCallback, useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type MouseEvent } from "react";
import { ArrowUpRight, Check, ChevronRight, CircleAlert, Info, ShieldAlert, TriangleAlert, X } from "lucide-react";
import { AnimatePresence, LazyMotion, domAnimation, m, useIsPresent } from "motion/react";
import { showAlertPopup, type Preferences } from "./preferences";
import "./styles/toasts.css";

const toastTypes = {
  error: { icon: CircleAlert, label: "Error", timeout: 8000 },
  high: { icon: ShieldAlert, label: "High severity", timeout: 12000 },
  medium: { icon: TriangleAlert, label: "Medium severity", timeout: 10000 },
  low: { icon: Info, label: "Low severity", timeout: 8000 },
  success: { icon: Check, label: "", timeout: 4000 },
};
const queueSize = 5;
const visibleCount = 3;
const peek = 18;
const expandedGap = 10;
const minimumHeight = 49;
const easing: [number, number, number, number] = [0.25, 0.75, 0.6, 0.98];

type NoticeDraft = {
  type: keyof typeof toastTypes;
  title: string;
  description?: string;
  score?: number;
  action?: { label: string; run: () => void };
};
type Notice = NoticeDraft & { id: number };

export function useToasts() {
  const [notices, setNotices] = useState<Notice[]>([]);
  const nextId = useRef(0);

  const notify = useCallback((drafts: NoticeDraft[]) => {
    if (!drafts.length) return;
    const newestFirst = drafts.map(draft => ({ ...draft, id: ++nextId.current })).reverse();
    setNotices(current => [...newestFirst, ...current].slice(0, queueSize));
  }, []);

  const dismiss = useCallback((id: number) => setNotices(current => current.filter(notice => notice.id !== id)), []);
  const filterAlertNotices = useCallback((filter: Preferences["popups"]) => {
    if (filter === "all") return;
    setNotices(current => current.filter(({ type }) =>
      type === "success" || type === "error" || showAlertPopup(filter, type)));
  }, []);

  return { notices, notify, dismiss, filterAlertNotices };
}

function ToastCard({ notice, expanded, interactive, pending, stackPaused, dismiss, measure, toggle }: {
  notice: Notice; expanded: boolean; interactive: boolean; pending: number; stackPaused: boolean;
  dismiss: (id: number) => void; measure: (id: number, height: number | null) => void; toggle: () => void;
}) {
  const { icon: Icon, timeout } = toastTypes[notice.type];
  const present = useIsPresent();
  const card = useRef<HTMLDivElement>(null);
  const remaining = useRef(timeout);
  const paused = stackPaused || !present;
  const action = notice.action;
  const score = notice.score == null ? null : `${notice.score}/100`;
  const scoreLabel = score === null ? null : `Risk score ${notice.score} out of 100`;
  const stackLabel = expanded ? "Collapse notifications" : `Expand notifications. ${pending} more.`;

  useLayoutEffect(() => {
    const node = card.current!;
    const update = () => measure(notice.id, node.offsetHeight);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(node);
    return () => {
      observer.disconnect();
      measure(notice.id, null);
    };
  }, [notice.id, measure]);

  useEffect(() => {
    if (paused) return;
    const started = performance.now();
    const timer = window.setTimeout(() => dismiss(notice.id), remaining.current);
    return () => {
      window.clearTimeout(timer);
      remaining.current = Math.max(0, remaining.current - (performance.now() - started));
    };
  }, [paused, notice.id, dismiss]);

  function close(event: MouseEvent<HTMLButtonElement>) {
    if (event.currentTarget.matches(":focus-visible")) {
      const item = event.currentTarget.closest(".toast-item");
      const neighbor = item?.nextElementSibling ?? item?.previousElementSibling;
      const next = neighbor?.querySelector<HTMLElement>(".toast-card:not([inert]) .toast-close");
      (next ?? document.querySelector<HTMLElement>(".app-nav [aria-current=page]"))?.focus({ preventScroll: true });
    }
    dismiss(notice.id);
  }

  return <div ref={card} className="toast-card" data-type={notice.type} inert={!interactive || !present}>
    <span className="toast-icon"><Icon size={16} strokeWidth={1.9} aria-hidden="true" /></span>
    <div className="toast-copy">
      {action ? <button type="button" className="toast-title toast-action" title={action.label}
        aria-label={`${notice.title}. ${action.label}`} onClick={() => { action.run(); dismiss(notice.id); }}>
        {notice.title}<ArrowUpRight size={13} aria-hidden="true" />
      </button> : <strong className="toast-title">{notice.title}</strong>}
      {notice.type === "error" && notice.description && <p className="toast-description">{notice.description}</p>}
    </div>
    {pending > 0 ? <button type="button" className="toast-next" onClick={toggle} aria-expanded={expanded}
      aria-label={scoreLabel === null ? stackLabel : `${scoreLabel}. ${stackLabel}`} title={stackLabel}>
      {score ?? <>+{pending}<ChevronRight size={12} aria-hidden="true" /></>}
    </button> : scoreLabel !== null && <span className="toast-score" aria-label={scoreLabel}>{score}</span>}
    <button type="button" className="icon-btn toast-close" aria-label={`Dismiss ${notice.title}`} title="Dismiss" onClick={close}>
      <X size={14} aria-hidden="true" />
    </button>
    <span className="toast-progress" aria-hidden="true" style={{
      animationDuration: `${timeout}ms`, animationPlayState: paused ? "paused" : "running",
    }} />
  </div>;
}

export function ToastViewport({ notices, dismiss }: { notices: Notice[]; dismiss: (id: number) => void }) {
  const notice = notices[0];
  const stack = useRef<HTMLDivElement>(null);
  const [announcement, setAnnouncement] = useState<{ id: number; text: string } | null>(null);
  const [heights, setHeights] = useState<Record<number, number>>({});
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [manualExpansion, setManualExpansion] = useState<boolean | null>(null);
  const [reducedMotion, setReducedMotion] = useState(() => matchMedia("(prefers-reduced-motion: reduce)").matches);
  const [hidden, setHidden] = useState(() => document.hidden);
  const expanded = notices.length > 1 && (manualExpansion ?? (hovered || focused));
  const stackPaused = hidden || hovered || focused || expanded;

  const measure = useCallback((id: number, height: number | null) => setHeights(current => {
    if (height === null) {
      if (!(id in current)) return current;
      const next = { ...current };
      delete next[id];
      return next;
    }
    return current[id] === height ? current : { ...current, [id]: height };
  }), []);

  useEffect(() => {
    if (!notice) return;
    const score = notice.score == null ? null : `Risk score ${notice.score} out of 100`;
    const text = [toastTypes[notice.type].label, notice.title, score, notice.description].filter(Boolean).join(". ");
    setAnnouncement(current => current && notice.id <= current.id ? current : { id: notice.id, text });
  }, [notice]);

  useLayoutEffect(() => {
    if (!focused) return;
    const active = document.activeElement;
    if (active !== document.body && !active?.closest(".toast-card[inert]")) return;
    const control = stack.current?.querySelector<HTMLElement>('[data-front="true"] .toast-card:not([inert]) .toast-close');
    (control ?? document.querySelector<HTMLElement>(".app-nav [aria-current=page]"))?.focus({ preventScroll: true });
  }, [focused, notices]);

  useEffect(() => {
    const update = () => setHidden(document.hidden);
    document.addEventListener("visibilitychange", update);
    return () => document.removeEventListener("visibilitychange", update);
  }, []);
  useEffect(() => {
    const query = matchMedia("(prefers-reduced-motion: reduce)");
    const update = (event: MediaQueryListEvent) => setReducedMotion(event.matches);
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    if (notices.length > 1) return;
    setManualExpansion(null);
    if (!notices.length) {
      setHovered(false);
      setFocused(false);
    }
  }, [notices.length]);
  useEffect(() => {
    if (manualExpansion !== true) return;
    function closeOutside(event: PointerEvent) {
      if (event.target instanceof Node && !stack.current?.contains(event.target)) setManualExpansion(null);
    }
    document.addEventListener("pointerdown", closeOutside);
    return () => document.removeEventListener("pointerdown", closeOutside);
  }, [manualExpansion]);

  const frontHeight = notice ? (heights[notice.id] ?? minimumHeight) : 0;
  let expandedOffset = 0;
  let stackHeight = 0;
  const layers = notices.map((item, depth) => {
    const height = heights[item.id] ?? minimumHeight;
    const scale = expanded ? 1 : 1 - Math.min(depth, visibleCount - 1) * 0.05;
    const bottom = expanded ? expandedOffset : Math.max(0, frontHeight + depth * peek - height * scale);
    expandedOffset += height + expandedGap;
    const visible = depth < visibleCount;
    if (visible) stackHeight = Math.max(stackHeight, bottom + height * scale);
    return { item, depth, bottom, scale, visible };
  });

  const resetClosed = () => setManualExpansion(current => current === false ? null : current);

  return <div className="toast-viewport">
    <div className="visually-hidden" role="status" aria-atomic="true">
      {announcement && <span key={announcement.id}>{announcement.text}</span>}
    </div>
    <div ref={stack} className="toast-stack" data-expanded={expanded} style={{ height: stackHeight }}
      onPointerEnter={event => {
        if (event.pointerType === "touch") return;
        if (!focused) resetClosed();
        setHovered(true);
      }}
      onPointerLeave={() => setHovered(false)}
      onFocus={event => {
        if (event.currentTarget.contains(event.relatedTarget) || !event.target.matches(":focus-visible")) return;
        if (!hovered) resetClosed();
        setFocused(true);
      }}
      onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false); }}
      onKeyDown={event => {
        if (event.key !== "Escape" || !expanded) return;
        event.stopPropagation();
        const frontControl = stack.current?.querySelector<HTMLElement>('[data-front="true"] .toast-next');
        frontControl?.focus({ preventScroll: true });
        setManualExpansion(false);
      }}>
      <LazyMotion features={domAnimation} strict>
        <AnimatePresence initial={false}>
          {layers.map(({ item, depth, bottom, scale, visible }) => {
            const front = depth === 0;
            const interactive = visible && (front || expanded);
            return <m.div key={item.id} className="toast-item" data-front={front}
              data-visible={visible} data-interactive={interactive}
              style={{ zIndex: queueSize - depth, "--toast-offset": `${-bottom}px`, "--toast-scale": scale } as CSSProperties}
              initial={reducedMotion ? false : { opacity: 0, y: front ? 26 : -bottom + 16, scale: front ? 0.98 : scale }}
              animate={{ opacity: visible ? 1 : 0, y: -bottom, scale }}
              exit={reducedMotion ? { opacity: 0 } : { opacity: 0, y: -bottom + (front ? 22 : 8), scale: scale * 0.98,
                transition: { duration: 0.19, ease: "easeIn" } }}
              transition={reducedMotion ? { duration: 0 } : { duration: 0.33, ease: easing }}>
              <ToastCard notice={item} expanded={expanded} interactive={interactive} pending={front ? notices.length - 1 : 0}
                stackPaused={stackPaused} dismiss={dismiss} measure={measure} toggle={() => setManualExpansion(!expanded)} />
            </m.div>;
          })}
        </AnimatePresence>
      </LazyMotion>
    </div>
  </div>;
}
