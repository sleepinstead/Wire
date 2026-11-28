export const rules = [
  ["ports", "Possible port scan", "Distinct TCP destination ports contacted by one source on the same destination.", "medium"],
  ["syn", "Repeated SYN activity", "TCP connection starts from the same source.", "high"],
  ["spike", "Traffic spike", "Packets from the same source across all protocols.", "medium"],
] as const;

export type Rule = typeof rules[number][0];
export const echoRule = ["echo", "Repeated ping requests", "ICMP echo requests from the same source.", "low"] as const;
export const echoThreshold = 12;
export type AlertSeverity = "high" | "medium" | "low";
export function showAlertPopup(filter: Preferences["popups"], severity: AlertSeverity) {
  return filter === "all" || (filter === "high" && severity === "high");
}
export const ruleUnits: Record<Rule, string> = { ports: "ports", syn: "SYNs", spike: "packets" };
export type Mode = "live" | "demo";
export type Span = "minute" | "all";
export type DemoPace = "presentation" | "observational" | "fast";
export type EngineSettings = Record<Rule, number> & { retention: number; demoPace: DemoPace };
export type Config = EngineSettings & { sound: boolean };

export type Preferences = {
  theme: "system" | "light" | "dark";
  capture: Mode;
  range: Span;
  popups: "all" | "high" | "off";
};

const key = "itds-preferences";

export function loadPreferences(): Preferences {
  const defaults: Preferences = { theme: "light", capture: "demo", range: "all", popups: "all" };
  try {
    if (localStorage.getItem("itds-theme") === "dark") defaults.theme = "dark";
    const saved = JSON.parse(localStorage.getItem(key) ?? "null");
    if (!saved) return defaults;
    return {
      theme: ["system", "light", "dark"].includes(saved.theme) ? saved.theme : defaults.theme,
      capture: saved.capture === "live" ? "live" : defaults.capture,
      range: saved.range === "minute" ? "minute" : defaults.range,
      popups: saved.popups === "high" || saved.popups === "off" ? saved.popups : defaults.popups,
    };
  } catch { return defaults; }
}

export function writePreferences(value: Preferences): boolean {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch {
    return false;
  }
}
